//! Lowers an admitted Go workspace receipt into the shared executable graph.

use std::collections::{BTreeMap, BTreeSet};

use crate::implementation_observation::{
    NativeDependencyFile, NativeDependencyOccurrence, SourceOwnership, SourceOwnershipAuthority,
};
use crate::program_semantics::go_observation::GoSelectedTestInventory;
use crate::program_semantics::native_graph::{
    NativeGraphCall, NativeGraphDeclaration, NativeGraphPackage, NativeGraphSpan,
    NativeGraphSymbol, NativeLanguageGraph, NativeStandardFunction, NativeStateAccess,
};

use sha2::{Digest, Sha256};

use super::{
    CallerKind, GoNativeWorkspaceObservation, GoObservationError, Implementation, ModuleCall,
    Resolution, Serialize, Span,
};
type Declarations = BTreeMap<(String, Span), String>;

fn nested_call_id(start_id: &str, end: usize) -> String {
    fact_id(&["go-exact-snapshot-call-v2", start_id, &end.to_string()])
}

fn declared_owners(
    ownerships: &[SourceOwnership],
) -> Result<BTreeMap<&str, &str>, GoObservationError> {
    let mut owners = BTreeMap::new();
    for binding in ownerships
        .iter()
        .filter(|entry| entry.authority() == SourceOwnershipAuthority::DeclaredModule)
    {
        if let Some(previous) = owners.insert(binding.source_path(), binding.owner())
            && previous != binding.owner()
        {
            return Err(GoObservationError::UnresolvedOwnership(
                binding.source_path().to_owned(),
            ));
        }
    }
    Ok(owners)
}

fn graph_state_access(symbol: &str, access: &super::StateAccess) -> NativeStateAccess {
    NativeStateAccess {
        boolean_field: access.boolean_field,
        exit_bool: access.exit_bool,
        receiver_stores: access.receiver_stores,
        symbol: symbol.to_owned(),
        root: graph_span(&access.root),
        field: access.name.clone(),
        site: graph_span(&access.field),
        receiver: access.receiver,
        read: access.read,
        write: access.write,
    }
}

fn graph_span(span: &Span) -> NativeGraphSpan {
    NativeGraphSpan {
        path: span.path.clone(),
        start_byte: span.start_byte,
        end_byte: span.end_byte,
        start_line: span.start_line,
        start_byte_column: span.start_byte_column,
    }
}

fn fact_id(parts: &[&str]) -> String {
    format!(
        "sha256:{:x}",
        Sha256::digest(parts.join("\u{0}").as_bytes())
    )
}

fn label(value: &impl Serialize) -> Result<String, GoObservationError> {
    let encoded = serde_json::to_value(value).map_err(|_| GoObservationError::WireEncoding)?;
    encoded
        .as_str()
        .map(str::to_owned)
        .ok_or(GoObservationError::WireEncoding)
}

const PARALLEL_LIMIT: &str = "SELECTED_TEST_PARALLEL_SCHEDULING_UNMODELED";

fn callback_limits(
    tests: &[GoSelectedTestInventory],
    symbols: &[NativeGraphSymbol],
    limitations: &mut Vec<String>,
) {
    if symbols.iter().any(|s| s.kind == "TEST_CALLBACK") {
        limitations.push("SELECTED_TEST_CALLBACK_EXECUTION_UNPROVEN".into());
        if tests
            .iter()
            .flat_map(|i| &i.profiles)
            .flat_map(|f| f.bodies.values())
            .any(crate::program_semantics::go_observation::test_observation::TestBodyEvidence::parallel_guard)
        {
            limitations.push(PARALLEL_LIMIT.into());
        }
    }
}

struct PredicatePath {
    predicate: usize,
    callee: String,
    parallel: Option<usize>,
}

impl GoNativeWorkspaceObservation {
    // Internal tests can call production declarations without an import.
    // Attribute only a compiler-bound target in the selected production set,
    // never a same-package test helper or a dynamic call.
    pub(crate) fn internal_test_references<'a>(
        &self,
        tests: &'a [GoSelectedTestInventory],
    ) -> Result<Vec<(NativeDependencyOccurrence<'a>, &'a str)>, GoObservationError> {
        let mut declarations = BTreeMap::new();
        for package in &self.observation.observed_packages {
            for decl in &package.declarations {
                let key = (
                    package.import_path.as_str(),
                    decl.receiver_type.as_deref(),
                    decl.name.as_str(),
                );
                declarations
                    .entry(key)
                    .and_modify(|unique| *unique = false)
                    .or_insert(decl.implementation == Implementation::SourceBody);
            }
        }
        let mut result = Vec::new();
        for inventory in tests {
            let package = inventory.package_path();
            for file in inventory.profiles.iter().filter(|file| !file.external) {
                for call in file.bodies.values().flat_map(|body| &body.calls) {
                    let Some(name) = call.name.as_deref() else {
                        continue;
                    };
                    if call.package.as_deref() != Some(package)
                        || declarations.get(&(package, call.receiver.as_deref(), name))
                            != Some(&true)
                    {
                        continue;
                    }
                    if result.len() >= super::MAX_RECORDS {
                        return Err(GoObservationError::ResourceLimit);
                    }
                    let evidence = file
                        .body_ref
                        .as_deref()
                        .ok_or(GoObservationError::InvalidResponse)?;
                    result.push((
                        NativeDependencyOccurrence {
                            file: NativeDependencyFile {
                                path: &file.path,
                                sha256: &file.digest,
                            },
                            start_byte: call.offset,
                            end_byte: call
                                .offset
                                .checked_add(1)
                                .ok_or(GoObservationError::InvalidResponse)?,
                            reference: package,
                        },
                        evidence,
                    ));
                }
            }
        }
        Ok(result)
    }

    // Preserve the historical envelope and analyzer identity for the facts
    // actually emitted. Several independent Go revisions share PSM v10.
    pub(in crate::program_semantics) fn model_identity(
        &self,
        graph: &NativeLanguageGraph,
    ) -> Result<
        (
            &'static str,
            u16,
            &'static str,
            crate::program_semantics::AnalyzerDescriptor,
        ),
        crate::program_semantics::ProgramSemanticError,
    > {
        use crate::program_semantics::{
            AnalyzerDescriptor, PROGRAM_SEMANTIC_MODEL_V7_SCHEMA, PROGRAM_SEMANTIC_MODEL_V8_SCHEMA,
            PROGRAM_SEMANTIC_MODEL_V9_SCHEMA, PROGRAM_SEMANTIC_MODEL_V10_SCHEMA,
            ProgramSemanticError,
        };
        let field_inventory = graph
            .source_declarations
            .iter()
            .flatten()
            .any(|d| d.boolean_fields.is_some());
        let (schema, schema_version, semantic_version, analyzer_version) =
            match self.schema_version() {
                5 => (PROGRAM_SEMANTIC_MODEL_V7_SCHEMA, 7, "7.0.0", "1.0.0"),
                6 => (PROGRAM_SEMANTIC_MODEL_V8_SCHEMA, 8, "8.0.0", "2.0.0"),
                7 => (PROGRAM_SEMANTIC_MODEL_V9_SCHEMA, 9, "9.0.0", "3.0.0"),
                8 => (PROGRAM_SEMANTIC_MODEL_V10_SCHEMA, 10, "10.0.0", "4.0.0"),
                9 if field_inventory => (PROGRAM_SEMANTIC_MODEL_V10_SCHEMA, 10, "10.8.0", "5.9.0"),
                9 if graph
                    .state_accesses
                    .iter()
                    .any(|a| a.receiver_stores.is_some()) =>
                {
                    (PROGRAM_SEMANTIC_MODEL_V10_SCHEMA, 10, "10.7.0", "5.7.0")
                }
                9 if graph.symbols.iter().any(|s| s.test_predicate.is_some()) => {
                    (PROGRAM_SEMANTIC_MODEL_V10_SCHEMA, 10, "10.6.0", "5.6.0")
                }
                9 if graph.symbols.iter().any(|s| s.test_body_ref.is_some()) => {
                    (PROGRAM_SEMANTIC_MODEL_V10_SCHEMA, 10, "10.5.0", "5.5.0")
                }
                9 if graph.symbols.iter().any(|s| s.test_source_ref.is_some()) => {
                    (PROGRAM_SEMANTIC_MODEL_V10_SCHEMA, 10, "10.2.0", "5.2.0")
                }
                9 => (PROGRAM_SEMANTIC_MODEL_V10_SCHEMA, 10, "10.1.0", "5.1.0"),
                _ => {
                    return Err(ProgramSemanticError::NativeGraph(
                        "unsupported Go receipt version".into(),
                    ));
                }
            };
        let callbacks = graph.symbols.iter().any(|s| s.kind == "TEST_CALLBACK");
        let parallel = graph.limitations.iter().any(|s| s == PARALLEL_LIMIT);
        let negated = graph.calls.iter().any(|call| call.negates_result);
        let partial = graph
            .calls
            .iter()
            .any(|call| call.partial_return_flow.is_some());
        let storage = graph
            .calls
            .iter()
            .any(NativeGraphCall::returns_through_storage);
        let linear = graph.symbols.iter().any(|s| s.linear_return);
        let semantic_version = if linear {
            "10.12.0"
        } else if storage {
            "10.11.0"
        } else if partial {
            "10.10.0"
        } else if negated {
            "10.9.0"
        } else {
            semantic_version
        };
        let analyzer_version = if linear {
            "5.14.0"
        } else if storage {
            "5.13.0"
        } else if partial {
            "5.12.0"
        } else if negated {
            "5.11.0"
        } else if parallel {
            "5.10.0"
        } else if callbacks && !field_inventory {
            "5.8.0"
        } else {
            analyzer_version
        };
        let analyzer = AnalyzerDescriptor {
            id: "fortress-go-program-semantics".into(),
            semantic_version: analyzer_version.into(),
            language: "go".into(),
            package_authority: format!("pinned-go-workspace-v{}", self.schema_version()),
            declaration_authority: if graph.symbols.iter().any(|s| s.test_source_ref.is_some()) {
                "go-types-source-bound-v9+go-test-selection-v1".into()
            } else {
                format!("go-types-source-bound-v{}", self.schema_version())
            },
            call_resolution_authority: if parallel {
                "go-types-static-direct-v9+go-test-ssa-v3".into()
            } else if callbacks {
                "go-types-static-direct-v9+go-test-ssa-v2".into()
            } else if graph.symbols.iter().any(|s| s.test_body_ref.is_some()) {
                "go-types-static-direct-v9+go-test-ssa-v1".into()
            } else {
                format!("go-types-static-direct-v{}", self.schema_version())
            },
        };
        Ok((schema, schema_version, semantic_version, analyzer))
    }

    fn graph_packages(&self) -> Result<Vec<NativeGraphPackage>, GoObservationError> {
        let workspace = self
            .observation
            .workspace
            .as_ref()
            .ok_or(GoObservationError::InvalidResponse)?;
        let mut packages = Vec::new();
        for module in workspace.compiler_modules() {
            for package in &module.packages {
                // Main packages are mandatory. Dependency candidates become
                // semantic packages only after the verified import walk.
                if !self
                    .observation
                    .observed_packages
                    .iter()
                    .any(|p| p.import_path == package.import_path)
                {
                    continue;
                }
                let mut source_files = self
                    .package_sources(module, package)
                    .into_iter()
                    .map(|file| file.path.to_owned())
                    .collect::<Vec<_>>();
                source_files.sort();
                if source_files.is_empty() {
                    return Err(GoObservationError::InvalidResponse);
                }
                packages.push(NativeGraphPackage {
                    import_path: package.import_path.clone(),
                    native_module: module.path.clone(),
                    source_files,
                });
            }
        }
        packages.sort_by(|left, right| left.import_path.cmp(&right.import_path));
        Ok(packages)
    }
    fn graph_declarations(
        &self,
        owners: &BTreeMap<&str, &str>,
    ) -> Result<Vec<NativeGraphDeclaration>, GoObservationError> {
        let mut source_declarations = Vec::<NativeGraphDeclaration>::new();
        if self.schema_version >= 8 {
            for package in &self.observation.observed_packages {
                let facts = package
                    .source_declarations
                    .as_ref()
                    .ok_or(GoObservationError::InvalidResponse)?;
                for fact in facts {
                    let owner = owners.get(fact.span.path.as_str()).ok_or_else(|| {
                        GoObservationError::UnresolvedOwnership(fact.span.path.clone())
                    })?;
                    source_declarations.push(NativeGraphDeclaration {
                        id: fact_id(&[
                            "go-exact-snapshot-source-declaration-v1",
                            &self.binding_sha256,
                            &package.import_path,
                            &fact.kind,
                            &fact.name,
                            &fact.span.path,
                            &fact.span.start_byte.to_string(),
                        ]),
                        package: package.import_path.clone(),
                        fortress_module: (*owner).to_owned(),
                        name: fact.name.clone(),
                        kind: fact.kind.clone(),
                        type_form: (!fact.type_form.is_empty()).then(|| fact.type_form.clone()),
                        boolean_fields: fact.boolean_fields_v1.as_ref().map(|inventory| {
                            inventory
                                .fields
                                .iter()
                                .map(|(name, site)| (name.clone(), graph_span(site)))
                                .collect()
                        }),
                        type_string: fact.type_string.clone(),
                        exported: fact.exported,
                        declaration: graph_span(&fact.span),
                    });
                }
            }
            source_declarations.sort_by(|left, right| left.id.cmp(&right.id));
            if source_declarations
                .windows(2)
                .any(|pair| pair[0].id == pair[1].id)
            {
                return Err(GoObservationError::InvalidResponse);
            }
        }
        Ok(source_declarations)
    }
    fn graph_symbols(
        &self,
        owners: &BTreeMap<&str, &str>,
    ) -> Result<(Vec<NativeGraphSymbol>, Declarations), GoObservationError> {
        let mut symbols = Vec::<NativeGraphSymbol>::new();
        let mut declarations = BTreeMap::<(String, Span), String>::new();
        for package in &self.observation.observed_packages {
            for declaration in &package.declarations {
                let owner = owners.get(declaration.span.path.as_str()).ok_or_else(|| {
                    GoObservationError::UnresolvedOwnership(declaration.span.path.clone())
                })?;
                let kind = label(&declaration.kind)?;
                let id = fact_id(&[
                    "go-exact-snapshot-symbol-v1",
                    &self.binding_sha256,
                    &package.import_path,
                    &kind,
                    &declaration.name,
                    &declaration.span.path,
                    &declaration.span.start_byte.to_string(),
                ]);
                if declarations
                    .insert(
                        (package.import_path.clone(), declaration.span.clone()),
                        id.clone(),
                    )
                    .is_some()
                {
                    return Err(GoObservationError::InvalidResponse);
                }
                symbols.push(NativeGraphSymbol {
                    test_source_ref: None,
                    test_body_ref: None,
                    test_predicate: None,
                    id,
                    package: package.import_path.clone(),
                    fortress_module: (*owner).to_owned(),
                    name: declaration.name.clone(),
                    kind,
                    signature: Some(declaration.declared_signature.clone()),
                    constant_bool_return: declaration.constant_bool_return,
                    linear_return: declaration.linear_return == Some(true),
                    effect_free_body: declaration.effect_free_body == Some(true),
                    receiver_type: declaration.receiver_type.clone(),
                    declaration: graph_span(&declaration.span),
                    has_body: declaration.implementation == Implementation::SourceBody,
                });
            }
        }
        Ok((symbols, declarations))
    }
    fn graph_calls(
        &self,
        owners: &BTreeMap<&str, &str>,
        declarations: &Declarations,
        symbols: &mut Vec<NativeGraphSymbol>,
    ) -> Result<(Vec<NativeGraphCall>, Vec<NativeStateAccess>), GoObservationError> {
        let mut synthetic = BTreeMap::<(String, String, usize), String>::new();
        let mut calls = Vec::new();
        let mut state_accesses = Vec::new();
        for package in &self.observation.observed_packages {
            let mut scope = |anchor: &Span, literal: bool| -> Result<String, GoObservationError> {
                let (kind, name) = if literal {
                    ("FUNCTION_LITERAL", "<function literal>")
                } else {
                    ("PACKAGE_INITIALIZER", "<package initializer>")
                };
                let key = (
                    package.import_path.clone(),
                    anchor.path.clone(),
                    if literal { anchor.start_byte } else { 0 },
                );
                if let Some(id) = synthetic.get(&key) {
                    Ok(id.clone())
                } else {
                    let owner = owners.get(anchor.path.as_str()).ok_or_else(|| {
                        GoObservationError::UnresolvedOwnership(anchor.path.clone())
                    })?;
                    let id = fact_id(&[
                        "go-exact-snapshot-scope-v1",
                        &self.binding_sha256,
                        &package.import_path,
                        kind,
                        &anchor.path,
                        &key.2.to_string(),
                    ]);
                    symbols.push(NativeGraphSymbol {
                        test_source_ref: None,
                        test_body_ref: None,
                        test_predicate: None,
                        id: id.clone(),
                        package: package.import_path.clone(),
                        fortress_module: (*owner).to_owned(),
                        name: name.into(),
                        kind: kind.into(),
                        signature: None,
                        constant_bool_return: None,
                        linear_return: false,
                        effect_free_body: false,
                        receiver_type: None,
                        declaration: graph_span(anchor),
                        has_body: true,
                    });
                    synthetic.insert(key, id.clone());
                    Ok(id)
                }
            };
            let shared = NativeGraphCall::shared_starts(
                package
                    .calls
                    .iter()
                    .map(|c| (c.span.path.as_str(), c.span.start_byte)),
            );
            for call in &package.calls {
                let caller_kind = call
                    .caller_kind
                    .ok_or(GoObservationError::InvalidResponse)?;
                let caller = match caller_kind {
                    CallerKind::Function => {
                        let span = call
                            .caller_declaration
                            .as_ref()
                            .ok_or(GoObservationError::InvalidResponse)?;
                        declarations
                            .get(&(package.import_path.clone(), span.clone()))
                            .cloned()
                            .ok_or(GoObservationError::InvalidResponse)?
                    }
                    CallerKind::FunctionLiteral => scope(
                        call.caller_declaration
                            .as_ref()
                            .ok_or(GoObservationError::InvalidResponse)?,
                        true,
                    )?,
                    CallerKind::PackageInitializer => scope(&call.span, false)?,
                };
                let mut edge = self.graph_call(&package.import_path, call, caller, declarations)?;
                if shared.contains(&(call.span.path.as_str(), call.span.start_byte)) {
                    edge.id = nested_call_id(&edge.id, call.span.end_byte);
                }
                if let Some(target) = &call.literal_target {
                    edge.callee = Some(scope(&target.declaration, true)?);
                }
                calls.push(edge);
            }
            for access in &package.state_accesses {
                // Non-declaration sites were checked against a literal target.
                let key = (package.import_path.clone(), access.caller.clone());
                let symbol = match declarations.get(&key) {
                    Some(id) => id.clone(),
                    None => scope(&access.caller, true)?,
                };
                state_accesses.push(graph_state_access(&symbol, access));
            }
        }
        Ok((calls, state_accesses))
    }
    fn graph_call(
        &self,
        package_path: &str,
        call: &ModuleCall,
        origin: String,
        declarations: &Declarations,
    ) -> Result<NativeGraphCall, GoObservationError> {
        let resolution = label(&call.resolution)?;
        let callee = if matches!(
            call.resolution,
            Resolution::DirectFunction
                | Resolution::DirectMethod
                | Resolution::StaticFunctionValue
                | Resolution::StaticInterfaceMethod
        ) {
            let target_package = call
                .declaration_package
                .as_ref()
                .ok_or(GoObservationError::InvalidResponse)?;
            let target = call
                .declaration
                .as_ref()
                .ok_or(GoObservationError::InvalidResponse)?;
            Some(
                declarations
                    .get(&(target_package.clone(), target.clone()))
                    .cloned()
                    .ok_or(GoObservationError::InvalidResponse)?,
            )
        } else {
            None
        };
        let id = fact_id(&[
            "go-exact-snapshot-call-v1",
            &self.binding_sha256,
            package_path,
            &call.span.path,
            &call.span.start_byte.to_string(),
        ]);
        let standard_function = if let Some(target) = &call.standard_function {
            let context = self
                .observation
                .context
                .as_ref()
                .ok_or(GoObservationError::InvalidResponse)?;
            Some(NativeStandardFunction {
                package: target.package.clone(),
                name: target
                    .static_binding
                    .as_ref()
                    .map(|binding| &binding.name)
                    .or(call.name.as_ref())
                    .cloned()
                    .ok_or(GoObservationError::InvalidResponse)?,
                target: format!("{}/{}", context.target_os, context.target_arch),
                export_set_ref: self
                    .observation
                    .standard_export_set_ref
                    .clone()
                    .ok_or(GoObservationError::InvalidResponse)?,
            })
        } else {
            None
        };
        Ok(NativeGraphCall {
            forwards_result: call.forwards_result,
            negates_result: call.negates_result,
            partial_return_flow: call.partial_return_flow,
            constant_unreachable: call.constant_unreachable,
            standard_function,
            id,
            caller: origin,
            callee,
            resolution,
            activation: label(&call.activation)?,
            site: graph_span(&call.span),
        })
    }

    // Package storage can be declared in another selected file. Match the
    // complete declaration span and package, including the external test suffix.
    fn verify_test_storage(
        &self,
        tests: &[GoSelectedTestInventory],
    ) -> Result<(), GoObservationError> {
        let mut variables = BTreeMap::new();
        for package in &self.observation.observed_packages {
            for decl in package
                .source_declarations
                .iter()
                .flatten()
                .filter(|d| d.kind == "VARIABLE")
            {
                variables.insert(
                    &decl.span,
                    (package.import_path.clone(), decl.name.as_str()),
                );
            }
        }
        for inventory in tests {
            for file in &inventory.profiles {
                for decl in file
                    .declarations
                    .iter()
                    .filter(|d| d.kind == "VARIABLE_DECLARATION")
                {
                    variables.insert(
                        &decl.span,
                        (
                            file.import_path(inventory.package_path()),
                            decl.name.as_str(),
                        ),
                    );
                }
            }
        }
        for inventory in tests {
            for file in &inventory.profiles {
                let package = file.import_path(inventory.package_path());
                for (root, name) in &file.storage {
                    if !variables
                        .get(root)
                        .is_some_and(|(owner, var)| owner == &package && *var == name.as_str())
                    {
                        return Err(GoObservationError::InvalidResponse);
                    }
                }
            }
        }
        Ok(())
    }

    fn registered_callback(
        parent: &NativeGraphSymbol,
        child: &NativeGraphSymbol,
        offset: usize,
    ) -> NativeGraphCall {
        NativeGraphCall {
            id: fact_id(&[
                "go-test-registration-v1",
                &parent.id,
                &offset.to_string(),
                &child.id,
            ]),
            caller: parent.id.clone(),
            callee: Some(child.id.clone()),
            resolution: "TEST_CALLBACK_REGISTRATION".into(),
            activation: "TEST_CALLBACK".into(),
            forwards_result: false,
            negates_result: false,
            partial_return_flow: None,
            constant_unreachable: false,
            standard_function: None,
            site: child.declaration.clone(),
        }
    }

    fn append_test_operations(
        tests: &[GoSelectedTestInventory],
        symbols: &[NativeGraphSymbol],
        calls: &mut Vec<NativeGraphCall>,
        state_accesses: &mut Vec<NativeStateAccess>,
    ) -> Result<(), GoObservationError> {
        let mut targets = BTreeMap::new();
        let mut callers = BTreeMap::new();
        for symbol in symbols {
            let site = &symbol.declaration;
            if symbol.test_body_ref.is_some() {
                callers.insert((site.path.as_str(), site.start_byte), symbol);
            }
            if symbol.has_body
                && matches!(
                    symbol.kind.as_str(),
                    "FUNCTION" | "METHOD" | "TEST_FUNCTION" | "TEST_METHOD"
                )
            {
                let key = (
                    symbol.package.as_str(),
                    symbol.receiver_type.as_deref(),
                    symbol.name.as_str(),
                );
                targets
                    .entry(key)
                    .and_modify(|target| *target = None)
                    .or_insert(Some(&symbol.id));
            }
        }
        for file in tests.iter().flat_map(|test| &test.profiles) {
            for (offset, body) in &file.bodies {
                let caller = callers
                    .get(&(file.path.as_str(), *offset))
                    .ok_or(GoObservationError::InvalidResponse)?;
                if let Some(cb) = &body.callback {
                    if calls.len() >= super::MAX_RECORDS {
                        return Err(GoObservationError::ResourceLimit);
                    }
                    let parent = callers
                        .get(&(file.path.as_str(), cb.parent))
                        .ok_or(GoObservationError::InvalidResponse)?;
                    calls.push(Self::registered_callback(parent, caller, cb.registration));
                }
                for access in &body.state_accesses {
                    if state_accesses.len() >= super::MAX_RECORDS {
                        return Err(GoObservationError::ResourceLimit);
                    }
                    state_accesses.push(graph_state_access(&caller.id, access));
                }
                for call in &body.calls {
                    if calls.len() >= super::MAX_RECORDS {
                        return Err(GoObservationError::ResourceLimit);
                    }
                    let target = call.package.as_deref().zip(call.name.as_deref()).and_then(
                        |(package, name)| {
                            targets
                                .get(&(package, call.receiver.as_deref(), name))
                                .copied()
                                .flatten()
                        },
                    );
                    let resolution = if target.is_some() {
                        "STATIC_TEST_CALL"
                    } else if call.name.is_some() {
                        "UNBOUND_TEST_TARGET"
                    } else {
                        "UNRESOLVED_TEST_CALL"
                    };
                    calls.push(NativeGraphCall {
                        id: fact_id(&["go-test-ssa-call-v1", &caller.id, &call.offset.to_string()]),
                        caller: caller.id.clone(),
                        callee: target.cloned(),
                        resolution: resolution.into(),
                        activation: match call.activation.as_str() {
                            "GO" => "GOROUTINE",
                            "DEFER" => "DEFERRED",
                            "ORDINARY" => "ORDINARY",
                            _ => return Err(GoObservationError::InvalidResponse),
                        }
                        .into(),
                        forwards_result: false,
                        negates_result: false,
                        partial_return_flow: None,
                        constant_unreachable: false,
                        standard_function: None,
                        site: NativeGraphSpan {
                            path: file.path.clone(),
                            start_byte: call.offset,
                            end_byte: call.offset + 1,
                            start_line: call.line,
                            start_byte_column: call.column,
                        },
                    });
                }
            }
        }
        Ok(())
    }

    // The compiler identifies a sole predicate and the branch that returns
    // immediately. Its result must follow from an effect-free implementation,
    // never from a contract, a passing test or an unresolved external call.
    fn close_test_paths(
        tests: &[GoSelectedTestInventory],
        packages: &[NativeGraphPackage],
        symbols: &mut [NativeGraphSymbol],
        calls: &mut [NativeGraphCall],
        state: &[NativeStateAccess],
    ) {
        let declarations = symbols
            .iter()
            .map(|s| (s.id.as_str(), s))
            .collect::<BTreeMap<_, _>>();
        let mut transfers = BTreeMap::new();
        let mut opaque = state
            .iter()
            .map(|a| a.symbol.as_str())
            .collect::<BTreeSet<_>>();
        let mut predicates = BTreeMap::new();
        for call in calls.iter().filter(|c| !c.constant_unreachable) {
            let caller = call.caller.as_str();
            if let (true, Some(id)) = (call.transfers_boolean(), call.callee.as_deref()) {
                transfers.insert(caller, (id, call.negates_result));
            } else {
                opaque.insert(caller);
            }
            if let ("STATIC_TEST_CALL", "ORDINARY", Some(id)) = (
                call.resolution.as_str(),
                call.activation.as_str(),
                call.callee.as_deref(),
            ) {
                predicates.insert(
                    (call.site.path.as_str(), call.site.start_byte),
                    (caller, id),
                );
            }
        }
        let authorized = packages
            .iter()
            .map(|p| p.import_path.as_str())
            .collect::<BTreeSet<_>>();
        let mut closed = BTreeMap::new();
        for file in tests.iter().flat_map(|i| &i.profiles) {
            if !file.functions_only
                || file
                    .imports
                    .iter()
                    .any(|(_, name, _)| name != "testing" && !authorized.contains(name.as_str()))
            {
                continue;
            }
            for (offset, body) in &file.bodies {
                if !body.state_accesses.is_empty() {
                    continue;
                }
                let key = (file.path.as_str(), *offset);
                if body.scalar_leaf && body.calls.is_empty() {
                    closed.insert(key, None);
                }
                for path in &body.conditional_returns {
                    let Some(&(caller, id)) = predicates.get(&(file.path.as_str(), path.predicate))
                    else {
                        continue;
                    };
                    let Some(start) = declarations.get(id) else {
                        continue;
                    };
                    let (chain, result) = start.boolean_return_chain(&declarations, &transfers, 16);
                    if declarations
                        .get(caller)
                        .is_some_and(|s| s.declaration.start_byte == *offset)
                        && chain.iter().all(|s| {
                            s.kind == "FUNCTION"
                                && s.signature.as_deref() == Some("func() bool")
                                && !opaque.contains(s.id.as_str())
                        })
                        && chain
                            .last()
                            .is_some_and(|s| s.effect_free_body && result == Some(path.result))
                    {
                        closed.insert(
                            key,
                            Some(PredicatePath {
                                predicate: path.predicate,
                                callee: id.to_owned(),
                                parallel: path.parallel,
                            }),
                        );
                    }
                }
            }
        }
        Self::mark_closed_test_paths(tests, symbols, calls, &closed);
    }

    fn mark_closed_test_paths(
        tests: &[GoSelectedTestInventory],
        symbols: &mut [NativeGraphSymbol],
        calls: &mut [NativeGraphCall],
        closed: &BTreeMap<(&str, usize), Option<PredicatePath>>,
    ) {
        let selected = tests
            .iter()
            .flat_map(GoSelectedTestInventory::tests)
            .map(|test| (test.path(), test.name()))
            .collect::<BTreeSet<_>>();
        let mut retained = BTreeMap::new();
        for symbol in symbols.iter_mut().filter(|s| s.test_body_ref.is_some()) {
            if let Some(predicate) = closed.get(&(
                symbol.declaration.path.as_str(),
                symbol.declaration.start_byte,
            )) {
                // A normal return after Parallel still has a scheduling effect.
                symbol.effect_free_body = predicate.as_ref().is_none_or(|p| p.parallel.is_none());
                if let Some(path) = predicate {
                    retained.insert(symbol.id.as_str(), path);
                    if symbol.kind == "TEST_FUNCTION"
                        && selected
                            .contains(&(symbol.declaration.path.as_str(), symbol.name.as_str()))
                    {
                        symbol.test_predicate = Some(path.callee.clone());
                    }
                }
            }
        }
        for call in calls {
            if retained.get(call.caller.as_str()).is_some_and(|path| {
                path.predicate != call.site.start_byte
                    && path.parallel != Some(call.site.start_byte)
            }) {
                call.constant_unreachable = true;
            }
        }
    }

    fn append_test_symbols(
        &self,
        tests: &[GoSelectedTestInventory],
        owners: &BTreeMap<&str, &str>,
        symbols: &mut Vec<NativeGraphSymbol>,
    ) -> Result<(), GoObservationError> {
        let selected = self
            .observation
            .selection
            .iter()
            .map(|entry| (entry.path.as_str(), entry.sha256.as_str()))
            .collect::<BTreeMap<_, _>>();
        for inventory in tests {
            for file in &inventory.profiles {
                if !file.path.ends_with("_test.go")
                    || selected.get(file.path.as_str()).copied() != Some(file.digest.as_str())
                {
                    return Err(GoObservationError::InvalidResponse);
                }
                let owner = owners
                    .get(file.path.as_str())
                    .ok_or_else(|| GoObservationError::UnresolvedOwnership(file.path.clone()))?;
                let package = file.import_path(inventory.package_path());
                let callbacks = file
                    .bodies
                    .values()
                    .filter_map(|b| b.callback.as_ref()).map(crate::program_semantics::go_observation::test_observation::TestCallback::declaration)
                    .collect::<Vec<_>>();
                for declaration in file.declarations.iter().chain(&callbacks) {
                    let kind = match declaration.kind.as_str() {
                        "FUNCTION_DECLARATION" => "TEST_FUNCTION",
                        "METHOD_DECLARATION" => "TEST_METHOD",
                        "TEST_CALLBACK" => "TEST_CALLBACK",
                        _ => continue,
                    };
                    if symbols.len() >= super::MAX_RECORDS {
                        return Err(GoObservationError::InvalidResponse);
                    }
                    let site = &declaration.span;
                    let body = file.bodies.get(&site.start_byte);
                    let id = fact_id(&[
                        "go-selected-test-symbol-v1",
                        &self.binding_sha256,
                        &file.reference,
                        &package,
                        kind,
                        &declaration.name,
                        &file.path,
                        &site.start_byte.to_string(),
                    ]);
                    symbols.push(NativeGraphSymbol {
                        id,
                        test_source_ref: Some(file.reference.clone()),
                        test_body_ref: body.and(file.body_ref.clone()),
                        test_predicate: None,
                        package: package.clone(),
                        fortress_module: (*owner).to_owned(),
                        name: declaration.name.clone(),
                        kind: kind.into(),
                        signature: body.map(|b| b.signature.clone()),
                        receiver_type: body.and_then(|b| b.receiver.clone()),
                        declaration: graph_span(site),
                        has_body: declaration.has_body(),
                        constant_bool_return: None,
                        linear_return: false,
                        effect_free_body: false,
                    });
                }
            }
        }
        Ok(())
    }

    fn graph_limitations(&self) -> Vec<String> {
        let mut limitations = self.observation.limitations.clone();
        if let Some(workspace) = &self.observation.workspace {
            limitations.extend(workspace.local_replacements.iter().map(|r| {
                let used = r.module.packages.iter().any(|candidate| {
                    self.observation
                        .observed_packages
                        .iter()
                        .any(|p| p.import_path == candidate.import_path)
                });
                let scope = if used {
                    "DEPENDENCY_ONLY"
                } else {
                    "UNUSED_LOCAL_REPLACEMENT"
                };
                format!(
                    "{scope} {}@{} {}/go.mod",
                    r.module.path, r.version, r.module.root_directory
                )
            }));
        }
        limitations.extend(
            self.nested_modules
                .iter()
                .map(|root| format!("NESTED_MODULE_NOT_SELECTED {root}/go.mod")),
        );
        limitations
    }

    /// Lowers verified caller and callee facts to one language-neutral graph.
    ///
    /// The exact snapshot's declared source ownership is required for every
    /// executable occurrence; missing or ambiguous ownership refuses lowering.
    pub(crate) fn native_program_graph(
        &self,
        ownerships: &[SourceOwnership],
        tests: &[GoSelectedTestInventory],
    ) -> Result<NativeLanguageGraph, GoObservationError> {
        if !matches!(self.schema_version, 5..=9) || !self.is_observed() {
            return Err(GoObservationError::UnsupportedContext);
        }
        let owners = declared_owners(ownerships)?;
        let packages = self.graph_packages()?;
        let source_declarations = self.graph_declarations(&owners)?;
        let (mut symbols, declarations) = self.graph_symbols(&owners)?;
        let (mut calls, mut state_accesses) =
            self.graph_calls(&owners, &declarations, &mut symbols)?;
        let mut limitations = self.graph_limitations();
        if self.schema_version == 9 && !tests.is_empty() {
            let production_count = symbols.len();
            self.append_test_symbols(tests, &owners, &mut symbols)?;
            if symbols.len() > production_count {
                if symbols[production_count..]
                    .iter()
                    .any(|s| s.test_body_ref.is_some())
                {
                    callback_limits(tests, &symbols[production_count..], &mut limitations);
                    self.verify_test_storage(tests)?;
                    let previous = state_accesses.len();
                    Self::append_test_operations(tests, &symbols, &mut calls, &mut state_accesses)?;
                    if previous < state_accesses.len() {
                        limitations.push("SELECTED_TEST_FIELD_OPERATIONS_PARTIAL".into());
                    }
                    Self::close_test_paths(
                        tests,
                        &packages,
                        &mut symbols,
                        &mut calls,
                        &state_accesses,
                    );
                    if symbols[production_count..]
                        .iter()
                        .any(|s| !s.effect_free_body)
                    {
                        limitations.push("SELECTED_TEST_EFFECT_BOUNDS_PARTIAL".into());
                    }
                } else {
                    limitations.push("SELECTED_TEST_DECLARATIONS_ONLY".into());
                }
                limitations.sort();
            }
        }
        symbols.sort_by(|left, right| left.id.cmp(&right.id));
        calls.sort_by(|left, right| left.id.cmp(&right.id));
        if symbols.windows(2).any(|pair| pair[0].id == pair[1].id)
            || calls.windows(2).any(|pair| pair[0].id == pair[1].id)
        {
            return Err(GoObservationError::InvalidResponse);
        }
        if calls.iter().any(NativeGraphCall::transfers_boolean) {
            let eligible = symbols
                .iter()
                .filter(|s| {
                    s.has_body
                        && s.kind == "FUNCTION"
                        && s.signature.as_deref() == Some("func() bool")
                })
                .map(|s| (s.id.as_str(), s.constant_bool_return))
                .collect::<BTreeMap<_, _>>();
            let mut seen = BTreeSet::new();
            for call in calls.iter().filter(|call| call.transfers_boolean()) {
                if eligible.get(call.caller.as_str()) != Some(&None)
                    || !call
                        .callee
                        .as_deref()
                        .is_some_and(|id| eligible.contains_key(id))
                    || !seen.insert(&call.caller)
                {
                    return Err(GoObservationError::InvalidResponse);
                }
            }
        }
        let call_topology =
            crate::program_semantics::graph::compile_native_language_topology(&symbols, &calls);
        Ok(NativeLanguageGraph {
            language: "go".into(),
            receipt_binding_sha256: self.binding_sha256.clone(),
            response_sha256: self.response_sha256.clone(),
            toolchain: self.observation.go_toolchain.clone(),
            packages,
            symbols,
            source_declarations: (self.schema_version >= 8).then_some(source_declarations),
            state_accesses,
            calls,
            call_topology,
            limitations,
        })
    }
}
