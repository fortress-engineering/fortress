//! Local MCP stdio translation of inspection, previews and a separate host-pinned canonical invocation.

use fortress_core::candidate::{
    CandidateInput, CandidateWorkspace, RETURN_EDIT_SCHEMA, SOURCE_EDIT_SCHEMA,
};
use fortress_core::development_governance::{NoGrantValidator, UnmediatedHost};
use fortress_core::migration_adapter::CanonicalMigrationAuthority;
use fortress_core::query::{MAX_REQUEST_BYTES, QueryRequest, QueryService};
use fortress_core::session::SessionOptions;
use fortress_core::wire::parse_public_json;
use serde::Deserialize;
use serde_json::{Value, json};
use std::io::{self, BufRead, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};

use crate::agent_wire::{
    ACTIVE_LIMIT, Active, CancelActive, Id, Incoming, RESPONSE_BYTES, Work, cancelled, failure,
    lock, ok, read_messages, write_response,
};

pub(super) fn serve<R: BufRead + Send + 'static, W: Write>(
    input: R,
    output: &mut W,
    query: &QueryService,
    root: &Path,
    storage: Option<&Path>,
) -> io::Result<()> {
    let active = Active::default();
    let _cancel_on_disconnect = CancelActive(Arc::clone(&active));
    let reader_active = Arc::clone(&active);
    let (sender, receiver) = mpsc::sync_channel(ACTIVE_LIMIT);
    let reader = std::thread::spawn(move || read_messages(input, &sender, &reader_active));
    let mut workspace = None;
    for frame in receiver {
        let response = match frame {
            Incoming::Reply(value) => value,
            Incoming::Work {
                id,
                request,
                cancel,
            } => {
                let response = if cancel.load(Ordering::Acquire) {
                    cancelled(&id)
                } else {
                    execute(&id, request, query, root, storage, &mut workspace, &cancel)
                };
                // Resolve publication and cancellation in the same active-ID critical section.
                let mut entries = lock(&active)?;
                let response = if cancel.load(Ordering::Acquire) {
                    cancelled(&id)
                } else {
                    response
                };
                entries.remove(&id);
                response
            }
        };
        write_response(output, &response)?;
    }
    reader
        .join()
        .map_err(|_| io::Error::other("MCP reader panicked"))?
}

fn request_argument(request: &Value) -> Value {
    json!({"type":"object","required":["request"],"additionalProperties":false,
           "properties":{"request":request}})
}

fn query_argument() -> Value {
    request_argument(&json!({
        "type":"object","additionalProperties":false,
        "required":["protocol_version","request_id","method","parameters"],
        "properties":{
            "protocol_version":{"enum":fortress_core::query::QUERY_PROTOCOL_VERSIONS},
            "request_id":{"type":"string","minLength":1,"maxLength":128},
            "method":{"type":"string","description":"Use native capabilities to identify supported methods."},
            "state_ref":{"type":["string","null"]},
            "context_ref":{"type":["string","null"]},
            "parameters":{"type":"object","description":"Native parameters for the selected method and edition."}
        }
    }))
}

fn candidate_argument() -> Value {
    let operations = json!({
        "type":"object","additionalProperties":false,
        "required":["schema_version","base_source_ref","context_ref","operations"],
        "properties":{
            "schema_version":{"enum":[1,2]},
            "base_source_ref":{"type":"string","pattern":"^sha256:[0-9a-f]{64}$"},
            "context_ref":{"type":"string","pattern":"^sha256:[0-9a-f]{64}$"},
            "operations":{"type":"array","maxItems":1024,"items":{"type":"object"},
                          "description":"Native migration operations with exact preimages and postimages."},
            "comparison_context":{"type":"object"}
        }
    });
    let edits: Value =
        serde_json::from_str(SOURCE_EDIT_SCHEMA).expect("registered source edit schema");
    let returns: Value =
        serde_json::from_str(RETURN_EDIT_SCHEMA).expect("registered return edit schema");
    request_argument(&json!({"oneOf":[operations, edits,returns]}))
}

fn tool(name: &str, description: &str, schema: &Value) -> Value {
    json!({"name":name,"description":description,"inputSchema":schema,
           "annotations":{"readOnlyHint":true,"openWorldHint":false}})
}

fn list_tools(candidates: bool) -> Value {
    let mut tools = vec![tool(
        "fortress_inspect",
        "Inspect one loaded repository with a native Fortress QueryRequest (versions 1–5). Start with method protocol and empty parameters, then use status for source freshness and assurance. Use method query with parameters.kind (for example modules, routes or findings) and method explain with parameters.selector for evidence. Preserve state and context references and follow continuation cursors. Use MCP notifications/cancelled with the outer JSON-RPC ID. Stale or unavailable evidence does not establish current conformance. Inspection runs no project code.",
        &query_argument(),
    )];
    if candidates {
        tools.push(tool("fortress_candidate_base",
            "Call with empty arguments before evaluating a candidate. Use the returned base_source_ref and context_ref in fortress_evaluate_candidate. Preparing the physical base can run bounded Fortress analysis without executing project code.",
            &json!({"type":"object","additionalProperties":false})));
        tools.push(tool("fortress_evaluate_candidate",
            "Evaluate exact file operations or version 1 source edits against a pinned base and context. Pin the original file digest. Supply byte offsets or select a Rust or Go free function by its final return and return_path of left/right binary operands, ignoring parentheses. An empty path selects a direct decimal literal. Only syntax and exact spelling are checked by selection. PROPOSED is a hypothetical result, with no permission to write or certify. For STALE_BASE, reconnect and obtain a fresh base before rebuilding the request. An oversized result requires the native overlay command and preloaded candidate inspection.",
            &candidate_argument()));
    }
    if candidates {
        tools.push(tool("fortress_docs",
            "Check generated documentation, preview operations or request a sync plan for review. Submit a reviewed plan through fortress docs sync. This connection cannot authorize writes.",
            &json!({"type":"object","additionalProperties":false,"required":["mode"],"properties":{"mode":{"enum":["check","preview","sync"]}}})));
        tools.push(tool("fortress_plan_canonical",
            "Discover a physical migration for supported Rust, Cargo, Go, Python, Markdown, JSON and mixed layouts. Review the proposed Standard edition, including Draft.6 for supported root CI workflows. Review the exact proposal before authorized application. An unchanged result covers structural checks only. No writes or project execution.",
            &json!({"type":"object","additionalProperties":false})));
        tools.push(tool("fortress_python_project",
            "Observe static Python project metadata, sibling lock identities and dependency-group references. No runtime selection, requirement validation or project execution.",
            &json!({"type":"object","additionalProperties":false,"required":["manifest"],"properties":{"manifest":{"type":"string","maxLength":4096,"minLength":1}}})));
        tools.push(tool("fortress_python_layout",
            "Inspect native Python src roles for observed pyproject.toml markers. Optionally select project directories relative to this root, using . for the root itself. No runtime, package ownership or certification is inferred.",
            &json!({"type":"object","additionalProperties":false,"properties":{"directories":{"type":"array","minItems":1,"maxItems":16,"items":{"type":"string","minLength":1,"maxLength":254}}}})));
    }
    json!({"tools":tools})
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Arguments<T> {
    request: T,
}

fn execute(
    id: &Id,
    work: Work,
    query: &QueryService,
    root: &Path,
    storage: Option<&Path>,
    workspace: &mut Option<CandidateWorkspace>,
    cancel: &AtomicBool,
) -> Value {
    let Work::Call(call) = work else {
        let mut listing = list_tools(storage.is_some());
        listing["_meta"] = json!({
            "fortress/hostCapability": crate::agent_capabilities::mcp(storage.is_some())
        });
        return ok(id, listing);
    };
    // The MCP metadata extension cannot supply authorization or alter query semantics.
    drop(call.metadata);
    if call.name == "fortress_inspect" {
        return inspect(id, call.arguments, query, cancel);
    }
    if matches!(
        call.name.as_str(),
        "fortress_candidate_base"
            | "fortress_evaluate_candidate"
            | "fortress_docs"
            | "fortress_plan_canonical"
            | "fortress_python_project"
            | "fortress_python_layout"
    ) && let Some(storage) = storage
    {
        return match candidate(&call.name, call.arguments, root, storage, workspace, cancel) {
            Ok(value) => tool_result(id, value, false),
            Err(error) => tool_result(id, json!({"error":error}), true),
        };
    }
    failure(
        &json!(id),
        -32602,
        "TOOL_UNAVAILABLE",
        "Tool is not advertised in this connection.",
    )
}

fn inspect(id: &Id, arguments: Value, query: &QueryService, cancel: &AtomicBool) -> Value {
    let request = serde_json::from_value::<Arguments<Value>>(arguments)
        .map_err(|_| "Expected one request object.")
        .and_then(|args| {
            QueryRequest::from_json_str(&args.request.to_string())
                .map_err(|_| "Expected a valid bounded Fortress QueryRequest.")
        });
    let Ok(request) = request else {
        return failure(
            &json!(id),
            -32602,
            "INVALID_PARAMETERS",
            request.unwrap_err(),
        );
    };
    if matches!(request.method.as_str(), "cancel" | "progress") {
        return failure(
            &json!(id),
            -32602,
            "INVALID_PARAMETERS",
            "Use MCP notifications/cancelled for transport cancellation.",
        );
    }
    let result = query.execute(&request, cancel);
    let is_error = result.error.is_some();
    let Ok(value) = result.to_canonical_bytes().and_then(|bytes| {
        serde_json::from_slice(&bytes).map_err(|error| {
            fortress_core::query::QueryError::new("INVALID_OUTPUT", error.to_string())
        })
    }) else {
        return failure(
            &json!(id),
            -32000,
            "RESOURCE_LIMIT",
            "Native response exceeded its bound.",
        );
    };
    tool_result(id, value, is_error)
}

fn tool_result(id: &Id, value: Value, is_error: bool) -> Value {
    let mut result =
        json!({"content":[{"type":"text","text":value.to_string()}],"isError":is_error});
    result["structuredContent"] = value;
    ok(id, result)
}

fn documentation_request(
    root: &Path,
    args: &Value,
) -> Result<Value, fortress_core::migration_governance::MigrationError> {
    use fortress_core::migration_adapter::CanonicalMigrationEvaluator;
    use fortress_core::migration_governance::MigrationError;
    use fortress_core::migration_governance::MigrationEvaluator;
    let error = |code: &str, message: &str| MigrationError {
        code: code.into(),
        message: message.into(),
        transaction_ref: None,
    };
    if args != &json!({"mode":"check"})
        && args != &json!({"mode":"preview"})
        && args != &json!({"mode":"sync"})
    {
        return Err(error(
            "INVALID_PARAMETERS",
            "Expected check, preview or sync.",
        ));
    }
    fortress_core::heavy_admission::assert_no_incomplete_migration(root)
        .map_err(|e| error("INCOMPLETE_MIGRATION", &e.to_string()))?;
    let source = CanonicalMigrationEvaluator.observe(root)?;
    let changes = fortress_core::documentation::documentation_operations(source.files())
        .map_err(|e| error("DOCUMENTATION_INPUT", &e))?;
    let mut result = json!({"base_source_ref":source.digest(),"current":changes.is_empty(),"changes":changes.len(),"permission":"NONE"});
    if args["mode"] == "preview" {
        result["operations"] = json!(changes);
    } else if args["mode"] == "sync" && !changes.is_empty() {
        use fortress_core::migration_adapter::DocumentationAuthority;
        use fortress_core::migration_governance::{MigrationOptions, preview_migration};
        let preview = preview_migration(
            &CanonicalMigrationEvaluator,
            &DocumentationAuthority,
            &source,
            changes,
            MigrationOptions::default(),
        )?;
        result["review_required"] = json!(true);
        result["plan"] = serde_json::from_slice(&preview.plan.to_canonical_bytes()?)
            .map_err(|e| error("INVALID_PLAN", &e.to_string()))?;
    }
    Ok(result)
}

fn canonical_request(
    root: &Path,
    args: &Value,
    cancel: &AtomicBool,
) -> Result<Value, fortress_core::migration_governance::MigrationError> {
    use fortress_core::bootstrap::{CanonicalDiscovery, discover_canonical_migration};
    use fortress_core::migration_governance::MigrationError;
    let error = |code: &str, message: &str| MigrationError {
        code: code.into(),
        message: message.into(),
        transaction_ref: None,
    };
    if !args.is_null() && !args.as_object().is_some_and(serde_json::Map::is_empty) {
        return Err(error(
            "INVALID_PARAMETERS",
            "Automatic discovery takes no arguments.",
        ));
    }
    if cancel.load(std::sync::atomic::Ordering::Acquire) {
        return Err(error(
            "CANCELLED",
            "Discovery cancelled before observation.",
        ));
    }
    let plan = std::thread::scope(|scope| {
        std::thread::Builder::new()
            .name("fortress-mcp-onboarding".into())
            .stack_size(8 * 1024 * 1024)
            .spawn_scoped(scope, || discover_canonical_migration(root))
            .map_err(|e| error("WORKER_UNAVAILABLE", &e.to_string()))?
            .join()
            .map_err(|_| error("WORKER_FAILED", "Canonical discovery failed."))?
            .map_err(|e| error("CANONICAL_DISCOVERY", &e.to_string()))
    })?;
    match plan {
        CanonicalDiscovery::Proposed(proposal) => {
            serde_json::to_value(proposal).map_err(|e| error("INVALID_PLAN", &e.to_string()))
        }
        CanonicalDiscovery::Unchanged(report) => Ok(report),
    }
}

fn python_request(name: &str, args: &Value, root: &Path) -> Result<Value, MigrationError> {
    let error = |code: &str, message: &str| MigrationError {
        code: code.into(),
        message: message.into(),
        transaction_ref: None,
    };
    if name == "fortress_python_layout" {
        let selected = match args.as_object() {
            Some(map) if map.is_empty() => None,
            Some(map) if map.len() == 1 && map.contains_key("directories") => Some(
                serde_json::from_value::<Vec<String>>(args["directories"].clone())
                    .map_err(|_| error("INVALID_PARAMETERS", "Expected project directories."))?,
            ),
            _ => {
                return Err(error(
                    "INVALID_PARAMETERS",
                    "Expected optional project directories.",
                ));
            }
        };
        let report = fortress_core::python_project_observation::observe_python_layout(
            root,
            selected.as_deref(),
        )
        .map_err(|e| error("PYTHON_LAYOUT", &e))?;
        if report.to_string().len() > RESPONSE_BYTES / 4 {
            return Err(error(
                "RESOURCE_LIMIT",
                "Use the native layout command for large reports.",
            ));
        }
        return Ok(report);
    }
    {
        let path = args
            .get("manifest")
            .and_then(Value::as_str)
            .filter(|_| args.as_object().is_some_and(|o| o.len() == 1))
            .ok_or_else(|| error("INVALID_PARAMETERS", "Expected one manifest path."))?;
        let report =
            fortress_core::python_project_observation::observe_python_project_inventory(root, path)
                .map_err(|e| error("PYTHON_PROJECT", &e.to_string()))?;
        serde_json::to_value(report).map_err(|e| error("RESULT_ENCODING", &e.to_string()))
    }
}

fn candidate(
    name: &str,
    args: Value,
    root: &Path,
    storage: &Path,
    workspace: &mut Option<CandidateWorkspace>,
    cancel: &AtomicBool,
) -> Result<Value, fortress_core::migration_governance::MigrationError> {
    use fortress_core::migration_governance::MigrationError;
    let error = |code: &str, message: &str| MigrationError {
        code: code.into(),
        message: message.into(),
        transaction_ref: None,
    };
    if matches!(name, "fortress_python_layout" | "fortress_python_project") {
        return python_request(name, &args, root);
    }
    if name == "fortress_plan_canonical" {
        return canonical_request(root, &args, cancel);
    }
    if name == "fortress_docs" {
        return documentation_request(root, &args);
    }
    let request = if name == "fortress_candidate_base" {
        if !args.is_null() && !args.as_object().is_some_and(serde_json::Map::is_empty) {
            return Err(error(
                "INVALID_PARAMETERS",
                "Candidate base takes no arguments.",
            ));
        }
        None
    } else {
        let args: Arguments<Value> = serde_json::from_value(args)
            .map_err(|_| error("INVALID_PARAMETERS", "Expected one CandidateRequest."))?;
        let body = args.request.to_string();
        if body.len() > MAX_REQUEST_BYTES {
            return Err(error(
                "RESOURCE_LIMIT",
                "Candidate request exceeds the MCP frame bound.",
            ));
        }
        Some(parse_public_json::<CandidateInput>(&body).map_err(|_| {
            error(
                "INVALID_PARAMETERS",
                "Expected a valid native CandidateRequest.",
            )
        })?)
    };
    if workspace.is_none() {
        *workspace = Some(CandidateWorkspace::open(
            root,
            storage,
            SessionOptions::default(),
        )?);
    }
    if cancel.load(Ordering::Acquire) {
        return Err(error("CANCELLED", "Request cancelled."));
    }
    let workspace = workspace
        .as_mut()
        .expect("explicit preparation installed the workspace");
    if let Some(request) = request {
        let authority = CanonicalMigrationAuthority {
            policy: None,
            host: &UnmediatedHost,
            validator: &NoGrantValidator,
            evaluation_time: None,
            reviewed_initial_intent_ref: None,
            finding_proposal: None,
            identity_plan: None,
        };
        let result = workspace.evaluate(
            "mcp",
            "preview",
            request.resolve(workspace)?,
            &authority,
            cancel,
        );
        workspace.release("mcp", "preview");
        let bytes = result?.to_canonical_bytes()?;
        if bytes.len() > RESPONSE_BYTES / 2 {
            return Err(error(
                "RESOURCE_LIMIT",
                "Proposal exceeds the inline MCP result bound.",
            ));
        }
        serde_json::from_slice(&bytes)
            .map_err(|_| error("INVALID_OUTPUT", "Invalid proposal projection."))
    } else {
        let base_state_ref = workspace
            .base_state()
            .digest()
            .map_err(|failure| error(&failure.code, &failure.message))?;
        Ok(
            json!({"status":"OBSERVED_BASE","permission":"NONE","actual_certification":false,
                  "request_schema_version":1,"base_source_ref":workspace.base_source_ref(),
                  "context_ref":workspace.context_ref(),"base_state_ref":base_state_ref}),
        )
    }
}

/// The launcher supplies a single action with the repository, plan and tool
/// already bound. No client-selected path reaches this capability.
pub(super) type GoAction<'a> = dyn Fn(&AtomicBool) -> Result<Value, String> + Sync + 'a;
#[derive(Clone, Copy)]
pub(super) enum GoInvocation<'a> {
    Verify(&'a GoAction<'a>),
    Package(&'a GoAction<'a>),
}

/// The installed host selects the repository and digest at process startup.
/// This session has no inspection cache, shell, policy override or generic writer.
pub(super) fn serve_reviewed<R: BufRead + Send + 'static, W: Write>(
    input: R,
    output: &mut W,
    root: &Path,
    pin: &str,
    host: Option<GoInvocation<'_>>,
) -> io::Result<()> {
    let active = Active::default();
    let _cancel_on_disconnect = CancelActive(Arc::clone(&active));
    let reader_active = Arc::clone(&active);
    let (sender, receiver) = mpsc::sync_channel(ACTIVE_LIMIT);
    let reader = std::thread::spawn(move || read_messages(input, &sender, &reader_active));
    let mut available = true;
    for frame in receiver {
        let response = match frame {
            Incoming::Reply(mut value) => {
                if value.pointer("/result/protocolVersion").is_some() {
                    value["result"]["instructions"] = json!(
                        "Only the canonical operation authorized by the launching host is available. A single attempt consumes the invocation. Reinspect with a new connection."
                    );
                }
                value
            }
            Incoming::Work {
                id,
                request,
                cancel,
            } => {
                let response = if cancel.load(Ordering::Acquire) {
                    cancelled(&id)
                } else {
                    reviewed_call(&id, request, root, pin, &mut available, &cancel, host)
                };
                // A committed receipt must survive a late cancellation.
                lock(&active)?.remove(&id);
                response
            }
        };
        write_response(output, &response)?;
    }
    reader
        .join()
        .map_err(|_| io::Error::other("MCP reader panicked"))?
}

fn reviewed_call(
    id: &Id,
    request: Work,
    root: &Path,
    pin: &str,
    available: &mut bool,
    cancel: &AtomicBool,
    host: Option<GoInvocation<'_>>,
) -> Value {
    let (name, description) = if matches!(host, Some(GoInvocation::Package(_))) {
        (
            "fortress_package_canonical_go",
            "Preview or export the reviewed Go distribution once using only host-selected source and output settings. No project execution or publication.",
        )
    } else if host.is_some() {
        (
            "fortress_verify_canonical_go",
            "Execute trusted native Go tests once on staged copies of the host-pinned original and migrated source. No sandbox or certification.",
        )
    } else {
        (
            "fortress_apply_canonical",
            "Apply only the host-authorized canonical proposal once. Rechecks the complete live proposal and transaction preconditions. No project execution or certification.",
        )
    };
    let Work::Call(call) = request else {
        return ok(
            id,
            json!({"tools":[{
                "name":name,"description":description,
                "inputSchema":{"type":"object","additionalProperties":false,"required":["proposal_digest"],"properties":{"proposal_digest":{"const":pin,"type":"string"}}},
                "annotations":{"readOnlyHint":false,"destructiveHint":true,"idempotentHint":false,"openWorldHint":matches!(host,Some(GoInvocation::Verify(_)))}
            }]}),
        );
    };
    if call.name != name
        || call.arguments != json!({"proposal_digest":pin})
        || call.metadata.is_some()
    {
        return failure(
            &json!(id),
            -32602,
            "INVALID_PARAMETERS",
            "Expected only the host-selected canonical proposal digest.",
        );
    }
    if !std::mem::take(available) {
        return tool_result(id, json!({"error":{"code":"INVOCATION_CONSUMED"}}), true);
    }
    let outcome = std::thread::scope(|scope| {
        std::thread::Builder::new()
            .name("fortress-reviewed-onboarding".into())
            .stack_size(8 * 1024 * 1024)
            .spawn_scoped(scope, || match host {
                None => apply_reviewed(root, pin, cancel),
                Some(GoInvocation::Package(package)) => {
                    package(cancel).map_err(|message| MigrationError {
                        code: "GO_PACKAGE_UNAVAILABLE".into(),
                        message,
                        transaction_ref: None,
                    })
                }
                Some(GoInvocation::Verify(verify)) => {
                    verify(cancel).map_err(|message| MigrationError {
                        code: "GO_VERIFICATION_UNAVAILABLE".into(),
                        message,
                        transaction_ref: None,
                    })
                }
            })
            .ok()?
            .join()
            .ok()
    });
    match outcome {
        Some(Ok(result)) => tool_result(id, result, false),
        Some(Err(error)) => tool_result(id, json!({"error":error}), true),
        None => tool_result(
            id,
            json!({"error":{"code":"WORKER_FAILED","message":"Inspect current repository and retained journal before further action."}}),
            true,
        ),
    }
}

use fortress_core::migration_governance::{
    BoundaryPhase, MigrationError, MutationBoundary, MutationObserver,
};
struct Invocation<'a>(&'a AtomicBool);
impl MutationObserver for Invocation<'_> {
    fn boundary(
        &self,
        _: u64,
        _: MutationBoundary,
        _: BoundaryPhase,
    ) -> Result<(), MigrationError> {
        if self.0.load(Ordering::Acquire) {
            return Err(MigrationError {
                code: "CANCELLED".into(),
                message: "Host invocation cancelled".into(),
                transaction_ref: None,
            });
        }
        Ok(())
    }
}

fn apply_reviewed(root: &Path, pin: &str, cancel: &AtomicBool) -> Result<Value, MigrationError> {
    use fortress_core::bootstrap::{
        BootstrapError, CanonicalDiscovery, apply_repository_onboarding_with_ports,
        discover_canonical_migration,
    };
    let error = |code: &str, message: String| MigrationError {
        code: code.into(),
        message,
        transaction_ref: None,
    };
    let convert = |e: BootstrapError| match e {
        BootstrapError::Migration(inner) => inner,
        other => error("ONBOARDING_ERROR", other.to_string()),
    };
    let CanonicalDiscovery::Proposed(proposal) =
        discover_canonical_migration(root).map_err(convert)?
    else {
        return Err(error("STALE_PLAN", "Repository already governed".into()));
    };
    if !proposal.is_ready() || proposal.digest() != pin {
        return Err(error(
            "STALE_PLAN",
            "Current executable proposal differs from host review".into(),
        ));
    }
    let storage = fortress_core::migration_adapter::default_migration_storage()?;
    if cancel.load(Ordering::Acquire) {
        return Err(error("CANCELLED", "Cancelled before application".into()));
    }
    let actual = apply_repository_onboarding_with_ports(
        root,
        &proposal,
        None,
        &storage,
        &Invocation(cancel),
    )
    .map_err(convert)?;
    let value =
        serde_json::to_value(actual).map_err(|e| error("RESULT_ENCODING", e.to_string()))?;
    if value.to_string().len() > RESPONSE_BYTES / 4 {
        return Ok(
            json!({"summary":true,"proposal_digest":pin,"migration_receipt_ref":value["migration_receipt_ref"],"actual_source_ref":value["actual_source_ref"],"actual_state_ref":value["actual_state_ref"],"certification":value["certification"]}),
        );
    }
    Ok(value)
}
