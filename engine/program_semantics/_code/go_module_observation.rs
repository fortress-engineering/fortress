//! Exact source and typed wire admission for the closed native Go module observer.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::path::Path;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};

use super::build_selection::{Disposition, valid_source_path};
use super::{
    Activation, Call, Context, Declaration, DeclarationKind, Diagnostic, ExactClosedPackage,
    GoBuildContext, GoCollectorPin, GoObservationError, GoRequest, Implementation, MAX_FILE,
    MAX_FILES, MAX_RECORDS, MAX_SOURCE, MAX_WIRE, Request, RequestFile, Resolution, SourceIdentity,
    SourceText, Span, Status, digest, display_name, has_case_alias, portable_ascii_path,
    seal_go_request, sha256,
};
use crate::implementation_observation::{
    ImplementationObservationInput, NativeDependencyBatch, NativeDependencyContext,
    NativeDependencyEndpoint, NativeDependencyFile, NativeDependencyLanguage,
    NativeDependencyOccurrence, NativeDependencyTarget, adapt_native_dependencies,
};
use crate::wire::parse_strict_json_bytes;

#[path = "go_callable.rs"]
mod callable;
#[path = "go_workspace_protocol.rs"]
mod workspace;
pub(crate) use callable::GoLinkedBodyEdition;
pub(crate) use workspace::authored_workspace_modules;
pub use workspace::{
    GoNativeWorkspaceObservation, GoWorkspaceAuthoredModule, GoWorkspaceMember,
    GoWorkspaceSelection,
};
pub(crate) use workspace::{
    admit_go_workspace, admit_go_workspace_v5, admit_go_workspace_v6, admit_go_workspace_v7,
    admit_go_workspace_v8, admit_go_workspace_v9,
};

const SCHEMA: &str = "urn:fortress:derived:v3:go-native-module-observation";
const PRODUCER: &str = "fortress.go-module-observations@0.1.0";
const LIMITATIONS: [&str; 6] = [
    "HOST_MUST_ESTABLISH_COMPLETE_ORDINARY_MODULE_AND_CONTEXT",
    "ONLY_REACHABLE_PURE_GO_LIBRARY_PACKAGES_ARE_OBSERVED",
    "NO_EXTERNAL_STANDARD_LIBRARY_CGO_WORKSPACE_OR_GENERATED_CONTEXT",
    "BODYLESS_DECLARATIONS_DO_NOT_ESTABLISH_IMPLEMENTATION",
    "NO_RUNTIME_EFFECT_REACHABILITY_OR_EXECUTION_PROOF",
    "INTERFACE_FUNCTION_VALUE_AND_OTHER_UNSUPPORTED_DISPATCH_REMAINS_UNRESOLVED",
];
const MAX_PACKAGES: usize = 8;
const MAX_IMPORTS: usize = 64;
const MAX_MOD: usize = 4096;

/// Identifies a package-scope type declaration for an independent comparison.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GoTypeSelector {
    /// Exact import path of the type's package.
    pub package_path: String,
    /// Type declaration name as spelled by its owning source.
    pub name: String,
}

/// Two explicitly selected native type declarations in the same package universe.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GoTypeComparison {
    /// First exact type selector.
    pub left: GoTypeSelector,
    /// Second exact type selector.
    pub right: GoTypeSelector,
}

/// Independently selected module and entry package within actual source.
#[derive(Clone, Copy)]
pub struct GoModuleSelection<'a> {
    /// Exact project-relative module root, with empty string for project root.
    pub directory: &'a str,
    /// Host-selected module identity, checked against exact captured go.mod bytes.
    pub module_path: &'a str,
    /// Exact entry import path derived from the selected module root.
    pub entry_path: &'a str,
    /// Selected compile target operating system.
    pub target_os: &'a str,
    /// Selected compile target architecture.
    pub target_arch: &'a str,
    /// Optional exact comparison within the reachable package universe.
    pub comparison: Option<&'a GoTypeComparison>,
}

#[derive(Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Package {
    import_path: String,
    directory: String,
}

#[derive(Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct ModuleIdentity {
    root_directory: String,
    path: String,
    definition: SourceIdentity,
    packages: Vec<Package>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct StaticBinding {
    name: String,
    variable: Span,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct FunctionReference {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    static_binding: Option<StaticBinding>,
    package: String,
    identifier: Span,
    qualifier: Option<Span>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    path: String,
    sha256: String,
    native_match: Option<bool>,
    disposition: Disposition,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    generated: Option<bool>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Import {
    target_package: String,
    alias: String,
    span: Span,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    standard_library: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct LiteralTarget {
    declaration: Span,
    body: Span,
    #[serde(skip_serializing_if = "Option::is_none")]
    variable: Option<Span>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ModuleCall {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    literal_target: Option<LiteralTarget>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    forwards_result: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    negates_result: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    partial_return_flow: Option<crate::program_semantics::native_graph::ReturnUse>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    constant_unreachable: bool,
    name: Option<String>,
    resolution: Resolution,
    activation: Activation,
    span: Span,
    declaration: Option<Span>,
    declaration_package: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    standard_function: Option<FunctionReference>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    local_function: Option<FunctionReference>,
    #[serde(skip_serializing_if = "Option::is_none")]
    caller_kind: Option<CallerKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    caller_declaration: Option<Span>,
    #[serde(skip_serializing_if = "Option::is_none")]
    caller_body: Option<Span>,
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum CallerKind {
    Function,
    FunctionLiteral,
    PackageInitializer,
}

impl ModuleCall {
    fn eligible_forwarder(&self) -> bool {
        !self.constant_unreachable
            && matches!(self.activation, Activation::Ordinary)
            && matches!(self.caller_kind, Some(CallerKind::Function))
            && self.caller_body.is_some()
            && self.declaration.is_some()
            && (matches!(self.resolution, Resolution::DirectFunction)
                || (matches!(self.resolution, Resolution::StaticFunctionValue)
                    && self.local_function.is_some()))
    }

    fn observed(&self) -> Call {
        // Check the proved target against the same declaration inventory as a
        // direct call. The wire and native graph retain the dispatch kind.
        let binding = self
            .local_function
            .as_ref()
            .and_then(|target| target.static_binding.as_ref());
        Call {
            name: binding
                .map(|item| item.name.clone())
                .or_else(|| self.name.clone()),
            resolution: if binding.is_some() {
                Resolution::DirectFunction
            } else if matches!(self.resolution, Resolution::StaticFunctionLiteral) {
                // The base declaration inventory has no literal entries. Check
                // the captured lexical target separately in verify_literal_target.
                if self.name.is_some() {
                    Resolution::UnresolvedFunctionValue
                } else {
                    Resolution::UnresolvedCallForm
                }
            } else if matches!(self.resolution, Resolution::StaticInterfaceMethod) {
                Resolution::DirectMethod
            } else {
                self.resolution.clone()
            },
            activation: self.activation.clone(),
            span: self.span.clone(),
            declaration: self.declaration.clone(),
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct BooleanFields {
    body: Span,
    fields: BTreeMap<String, Span>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SourceDeclaration {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    boolean_fields_v1: Option<BooleanFields>,
    name: String,
    kind: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    type_form: String,
    type_string: String,
    exported: bool,
    span: Span,
}

pub(super) fn boolean_marker<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> Result<Option<bool>, D::Error> {
    if bool::deserialize(input)? {
        Ok(Some(true))
    } else {
        Err(serde::de::Error::custom(
            "compiler marker must be true when present",
        ))
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StateAccess {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    receiver_alias_v1: Option<Span>,
    #[serde(
        default,
        deserialize_with = "boolean_marker",
        skip_serializing_if = "Option::is_none"
    )]
    boolean_field: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) exit_bool: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) receiver_stores: Option<usize>,
    caller: Span,
    body: Span,
    pub(super) root: Span,
    base: Span,
    pub(super) field: Span,
    pub(super) name: String,
    pub(super) receiver: bool,
    read: bool,
    write: bool,
}

impl StateAccess {
    fn verify_store_bounds(package: &Facts) -> Result<(), GoObservationError> {
        let mut bounds = BTreeMap::new();
        for access in &package.state_accesses {
            if let Some(count) = access.receiver_stores
                && (count == 0
                    || bounds
                        .insert(&access.caller, (count, &access.root))
                        .is_some())
            {
                return Err(GoObservationError::InvalidResponse);
            }
        }
        if bounds.is_empty() {
            return Ok(());
        }
        for access in &package.state_accesses {
            if let Some((remaining, root)) = bounds.get_mut(&access.caller) {
                if *remaining == 0
                    || *root != &access.root
                    || access.read
                    || access.exit_bool.is_none()
                {
                    return Err(GoObservationError::InvalidResponse);
                }
                *remaining -= 1;
            }
        }
        if bounds.values().any(|(remaining, _)| *remaining != 0)
            || package
                .calls
                .iter()
                .filter_map(|call| call.caller_declaration.as_ref())
                .any(|caller| bounds.contains_key(caller))
        {
            return Err(GoObservationError::InvalidResponse);
        }
        Ok(())
    }

    // Production and Test workers emit the same physical field witnesses.
    fn verify_site<'a>(
        &self,
        source: &'a SourceText<'_>,
        receiver: Option<&str>,
    ) -> Result<&'a str, GoObservationError> {
        let body = source.span(&self.body)?;
        let base = source.span(&self.base)?;
        // The SSA root remains the actual receiver. A distinct local
        // selector must also bind its declaration in this exact body.
        let root_name = if let Some(alias) = &self.receiver_alias_v1 {
            if !self.receiver
                || !receiver.is_some_and(|r| r.starts_with('*'))
                || alias.path != self.body.path
                || alias.start_byte <= self.body.start_byte
                || alias.end_byte >= self.base.start_byte
                || source.span(alias)? != base
            {
                return Err(GoObservationError::InvalidResponse);
            }
            source.span(&self.root)?
        } else {
            base
        };
        if !(self.read || self.write)
            || (self.boolean_field.is_some() && !self.receiver)
            || (self.exit_bool.is_some()
                && (self.boolean_field.is_none()
                    || !self.write
                    || !receiver.is_some_and(|r| r.starts_with('*'))))
            || self.body.path != self.caller.path
            || self.base.path != self.body.path
            || self.field.path != self.body.path
            || self.caller.end_byte > self.body.start_byte
            || self.body.start_byte >= self.base.start_byte
            || self.base.end_byte >= self.field.start_byte
            || self.field.end_byte >= self.body.end_byte
            || !body.starts_with('{')
            || !body.ends_with('}')
            || !display_name(base)
            || !display_name(&self.name)
            || self.name != source.span(&self.field)?
            || (self.receiver
                && (receiver.is_none()
                    || self.root.path != self.caller.path
                    || self.root.end_byte >= self.caller.start_byte
                    || !display_name(root_name)
                    || source.span(&self.root)? != root_name))
        {
            return Err(GoObservationError::InvalidResponse);
        }
        Ok(root_name)
    }

    pub(super) fn bind_test_site<'a>(
        &mut self,
        source: &'a SourceText<'_>,
        caller: &Span,
        extent: &Span,
        receiver: Option<&str>,
    ) -> Result<&'a str, GoObservationError> {
        let (parent, name) = caller
            .path
            .rsplit_once('/')
            .map_or(("", caller.path.as_str()), |(dir, name)| {
                (&caller.path[..=dir.len()], name)
            });
        for site in [
            &mut self.caller,
            &mut self.body,
            &mut self.field,
            &mut self.base,
        ]
        .into_iter()
        .chain(&mut self.receiver_alias_v1)
        {
            if site.path != name {
                return Err(GoObservationError::InvalidResponse);
            }
            site.path.clone_from(&caller.path);
        }
        if self.root.path.contains(['/', '\\']) || &self.caller != caller || &self.body != extent {
            return Err(GoObservationError::InvalidResponse);
        }
        self.root.path.insert_str(0, parent);
        self.verify_site(source, receiver)
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Facts {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    state_accesses: Vec<StateAccess>,
    import_path: String,
    package_name: String,
    imports: Vec<Import>,
    declarations: Vec<Declaration>,
    calls: Vec<ModuleCall>,
    #[serde(skip_serializing_if = "Option::is_none")]
    source_declarations: Option<Vec<SourceDeclaration>>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Comparison {
    left: GoTypeSelector,
    right: GoTypeSelector,
    identical: bool,
    left_source: Span,
    right_source: Span,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Response {
    schema_version: u16,
    producer: String,
    go_toolchain: String,
    request_sha256: String,
    context_sha256: Option<String>,
    context: Option<Context>,
    build_context: Option<GoBuildContext>,
    module: Option<ModuleIdentity>,
    status: Status,
    diagnostic: Option<Diagnostic>,
    selection: Vec<Selection>,
    observed_packages: Vec<Facts>,
    type_comparison: Option<Comparison>,
    limitations: Vec<String>,
}

/// A verified native Go module observation, separate from PSM and certification.
#[derive(Serialize)]
pub struct GoNativeModuleObservation {
    #[serde(rename = "$schema")]
    schema: &'static str,
    schema_version: u16,
    binding_sha256: String,
    response_sha256: String,
    provenance: serde_json::Value,
    observation: Response,
}

impl GoNativeModuleObservation {
    pub(crate) const fn status(&self) -> &Status {
        &self.observation.status
    }

    pub(crate) fn matches_actual_source(&self, view_digest: &str, authority_digest: &str) -> bool {
        self.provenance["actual"] == true
            && self.provenance["source_view_sha256"] == view_digest
            && self.provenance["authority_sha256"] == authority_digest
    }

    pub(crate) fn region_source(&self, path: &str) -> Option<(&str, bool)> {
        let entry = self
            .observation
            .selection
            .iter()
            .find(|entry| entry.path == path)?;
        Some((
            entry.sha256.as_str(),
            entry.disposition == Disposition::SelectedGoSource,
        ))
    }

    pub(crate) fn declaration_regions<'a>(
        &'a self,
        path: &'a str,
    ) -> impl Iterator<Item = (usize, usize, usize, bool)> + 'a {
        self.observation
            .observed_packages
            .iter()
            .enumerate()
            .flat_map(move |(package, facts)| {
                facts
                    .declarations
                    .iter()
                    .enumerate()
                    .filter(move |(_, declaration)| declaration.span.path == path)
                    .map(move |(index, declaration)| {
                        (
                            package,
                            index,
                            declaration.span.start_line,
                            declaration.implementation == Implementation::SourceBody,
                        )
                    })
            })
    }

    pub(crate) fn profile_declarations<'a>(
        &'a self,
        path: &'a str,
    ) -> impl Iterator<Item = (usize, usize, &'a str, &'static str, usize, bool)> + 'a {
        self.observation
            .observed_packages
            .iter()
            .enumerate()
            .flat_map(move |(package, facts)| {
                facts
                    .declarations
                    .iter()
                    .enumerate()
                    .filter(move |(_, declaration)| declaration.span.path == path)
                    .map(move |(index, declaration)| {
                        let kind = match declaration.kind {
                            DeclarationKind::Function => "FUNCTION_DECLARATION",
                            DeclarationKind::Method => "METHOD_DECLARATION",
                        };
                        (
                            package,
                            index,
                            declaration.name.as_str(),
                            kind,
                            declaration.span.start_line,
                            declaration.implementation == Implementation::SourceBody,
                        )
                    })
            })
    }

    pub(crate) fn profile_imports<'a>(
        &'a self,
        path: &'a str,
    ) -> impl Iterator<Item = (usize, usize, &'a str, usize)> + 'a {
        self.observation
            .observed_packages
            .iter()
            .enumerate()
            .flat_map(move |(package, facts)| {
                facts
                    .imports
                    .iter()
                    .enumerate()
                    .filter(move |(_, import)| import.span.path == path)
                    .map(move |(index, import)| {
                        (
                            package,
                            index,
                            import.target_package.as_str(),
                            import.span.start_line,
                        )
                    })
            })
    }

    pub(crate) fn import_regions<'a>(
        &'a self,
        path: &'a str,
    ) -> impl Iterator<Item = (usize, usize, usize)> + 'a {
        self.observation
            .observed_packages
            .iter()
            .enumerate()
            .flat_map(move |(package, facts)| {
                facts
                    .imports
                    .iter()
                    .enumerate()
                    .filter(move |(_, import)| import.span.path == path)
                    .map(move |(index, import)| (package, index, import.span.start_line))
            })
    }
}

pub(crate) struct GoModuleRequest<'a> {
    base: GoRequest<'a>,
    build_context: GoBuildContext,
    module: ModuleIdentity,
    comparison: Option<&'a GoTypeComparison>,
    owners: BTreeMap<&'a str, String>,
}

fn reserved(segment: &str) -> bool {
    matches!(segment, "internal" | "vendor" | "testdata" | "__fortress")
}

fn relative_directory(value: &str) -> bool {
    value.is_empty()
        || portable_ascii_path(value)
            && value.split('/').all(|component| {
                component == "_code"
                    || !reserved(component)
                        && component
                            .as_bytes()
                            .first()
                            .is_some_and(u8::is_ascii_lowercase)
                        && component
                            .bytes()
                            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
            })
}

fn exact_module_path(value: &str) -> bool {
    if !portable_ascii_path(value) || value.split('/').any(reserved) {
        return false;
    }
    let mut parts = value.split('/');
    let host = parts.next().unwrap_or_default();
    let Some((_, top_level)) = host.rsplit_once('.') else {
        return false;
    };
    top_level.bytes().all(|c| c.is_ascii_lowercase())
        && host.split(['.', '-']).all(|label| {
            !label.is_empty()
                && label
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        })
        && parts.all(|segment| {
            segment
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_lowercase)
                && segment.bytes().all(|c| {
                    c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-')
                })
        })
}

// Limit the host's candidate selection to unquoted closed-workspace paths.
// The v9 worker parses the original bytes with the SDK's modfile package.
fn manifest_lines(bytes: &[u8]) -> Result<Vec<&str>, GoObservationError> {
    if bytes.len() > MAX_MOD {
        return Err(GoObservationError::ResourceLimit);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| GoObservationError::UnsupportedContext)?;
    let mut lines = Vec::new();
    for line in text.lines() {
        if line.chars().any(|ch| ch.is_control() && ch != '\t') {
            return Err(GoObservationError::UnsupportedContext);
        }
        let code = match line.split_once("//") {
            Some((prefix, _)) if prefix.is_empty() || prefix.ends_with([' ', '\t']) => prefix,
            Some(_) => return Err(GoObservationError::UnsupportedContext),
            None => line,
        };
        if !code.is_ascii() {
            return Err(GoObservationError::UnsupportedContext);
        }
        if !code.trim().is_empty() {
            lines.push(code.trim());
        }
    }
    Ok(lines)
}

fn selected_module_path(bytes: &[u8]) -> Result<&str, GoObservationError> {
    let lines = manifest_lines(bytes)?;
    module_header(&lines)
}

fn module_header<'a>(lines: &[&'a str]) -> Result<&'a str, GoObservationError> {
    let [module, version] = lines else {
        return Err(GoObservationError::UnsupportedContext);
    };
    let mut words = module.split_ascii_whitespace();
    if let (Some("module"), Some(path), None) = (words.next(), words.next(), words.next())
        && exact_module_path(path)
        && version.split_ascii_whitespace().eq(["go", "1.22"])
    {
        return Ok(path);
    }
    Err(GoObservationError::UnsupportedContext)
}

fn module_definition(bytes: &[u8], expected: &str) -> Result<(), GoObservationError> {
    if selected_module_path(bytes)? == expected {
        Ok(())
    } else {
        Err(GoObservationError::UnsupportedContext)
    }
}

fn validate_setup(
    closed: ExactClosedPackage<'_>,
    selection: GoModuleSelection<'_>,
    pin: &GoCollectorPin<'_>,
    context: &mut GoBuildContext,
) -> Result<(), GoObservationError> {
    if ![
        closed.source_fingerprint,
        closed.authority_digest,
        pin.executable_sha256,
        pin.supervisor_context_sha256,
    ]
    .into_iter()
    .all(digest)
        || !matches!(pin.go_toolchain, "go1.22.2" | "go1.22.12")
    {
        return Err(GoObservationError::InvalidTrustedBinding);
    }
    if !exact_module_path(selection.module_path)
        || !portable_ascii_path(selection.entry_path)
        || (!selection.directory.is_empty()
            && (!portable_ascii_path(selection.directory)
                || selection.directory.split('/').any(reserved)))
        || !matches!(selection.target_os, "windows" | "linux")
        || selection.target_arch != "amd64"
        || selection.comparison.is_some_and(|pair| {
            [&pair.left, &pair.right].into_iter().any(|part| {
                !portable_ascii_path(&part.package_path)
                    || part.name.len() > 96
                    || !part
                        .name
                        .as_bytes()
                        .first()
                        .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
                    || !part
                        .name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            })
        })
    {
        return Err(GoObservationError::UnsupportedContext);
    }
    context.admit(closed)
}

fn marker(name: &str) -> bool {
    [
        "go.mod",
        "go.work",
        "go.sum",
        "go.work.sum",
        "godebug",
        ".godebug",
    ]
    .iter()
    .any(|marker| name.eq_ignore_ascii_case(marker))
}

#[derive(Default)]
struct Inventory<'a> {
    files: BTreeMap<&'a str, SourceText<'a>>,
    owners: BTreeMap<&'a str, String>,
    wire: Vec<RequestFile<'a>>,
    identities: Vec<SourceIdentity>,
    packages: BTreeMap<String, String>,
}

impl<'a> Inventory<'a> {
    fn capture(
        closed: ExactClosedPackage<'a>,
        selection: GoModuleSelection<'_>,
        prefix: &str,
        definition: &str,
    ) -> Result<Self, GoObservationError> {
        let mut inventory = Self::default();
        let mut total = 0;
        let mut folded = BTreeSet::new();
        for (path, bytes) in closed.source.files() {
            // The original project selects these canonical Module contracts as
            // authority in an inert Go directory. Exact source still binds them.
            if path == definition
                || path.starts_with("__fortress/")
                || closed.logical_contracts.contains(path)
            {
                continue;
            }
            let (dir, file) = path.rsplit_once('/').unwrap_or(("", path));
            if has_case_alias(path, selection.directory)
                || path == selection.directory
                || marker(file)
                    && (dir.is_empty()
                        || selection
                            .directory
                            .strip_prefix(dir)
                            .is_some_and(|rest| rest.starts_with('/')))
            {
                return Err(GoObservationError::UnsupportedContext);
            }
            let Some(relative) = path.strip_prefix(prefix) else {
                continue;
            };
            let (relative_dir, filename) = relative.rsplit_once('/').unwrap_or(("", relative));
            if !relative_directory(relative_dir) {
                return Err(GoObservationError::UnsupportedContext);
            }
            if matches!(
                filename,
                "README.md" | "LICENSE" | "LICENSE.txt" | "LICENSE.md" | "contract.json"
            ) {
                continue;
            }
            if !valid_source_path(path, dir, filename)
                || Path::new(filename).extension() != Some(OsStr::new("go"))
                || !folded.insert(path.to_ascii_lowercase())
            {
                return Err(GoObservationError::UnsupportedContext);
            }
            total += bytes.len();
            if bytes.len() > MAX_FILE || total > MAX_SOURCE || inventory.files.len() >= MAX_FILES {
                return Err(GoObservationError::ResourceLimit);
            }
            let package = if relative_dir.is_empty() {
                selection.module_path.to_owned()
            } else {
                format!("{}/{relative_dir}", selection.module_path)
            };
            if !portable_ascii_path(&package) {
                return Err(GoObservationError::UnsupportedContext);
            }
            inventory
                .packages
                .entry(package.clone())
                .or_insert_with(|| {
                    if relative_dir.is_empty() {
                        ".".into()
                    } else {
                        relative_dir.into()
                    }
                });
            if inventory.packages.len() > MAX_PACKAGES {
                return Err(GoObservationError::ResourceLimit);
            }
            let sha = sha256(bytes);
            inventory
                .files
                .insert(path.as_str(), SourceText::new(bytes)?);
            inventory.owners.insert(path.as_str(), package);
            inventory.identities.push(SourceIdentity {
                path: path.clone(),
                sha256: sha.clone(),
            });
            inventory.wire.push(RequestFile {
                path,
                sha256: sha,
                source_base64: STANDARD.encode(bytes),
            });
        }
        if !inventory.packages.contains_key(selection.entry_path) {
            return Err(GoObservationError::UnsupportedContext);
        }
        Ok(inventory)
    }
}

#[derive(Serialize)]
struct WireModule<'a> {
    root_directory: &'a str,
    path: &'a str,
    definition: RequestFile<'a>,
    packages: &'a [Package],
}

#[derive(Serialize)]
struct WireRequest<'a, 'source> {
    #[serde(flatten)]
    request: Request<'source>,
    build_context: &'a GoBuildContext,
    module: WireModule<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    type_comparison: Option<&'a GoTypeComparison>,
}

#[derive(Serialize)]
struct WireContext<'a> {
    source_context: &'a Context,
    build_context: &'a GoBuildContext,
    module: &'a ModuleIdentity,
}

pub(crate) fn admit_go_module<'a>(
    closed: ExactClosedPackage<'a>,
    selected: GoModuleSelection<'a>,
    pin: &'a GoCollectorPin<'a>,
    mut build_context: GoBuildContext,
) -> Result<GoModuleRequest<'a>, GoObservationError> {
    if !closed.actual {
        return Err(GoObservationError::UnsupportedContext);
    }
    validate_setup(closed, selected, pin, &mut build_context)?;
    let prefix = if selected.directory.is_empty() {
        String::new()
    } else {
        format!("{}/", selected.directory)
    };
    let path = format!("{prefix}go.mod");
    let definition = closed
        .source
        .bytes(&path)
        .ok_or(GoObservationError::UnsupportedContext)?;
    module_definition(definition, selected.module_path)?;
    let inventory = Inventory::capture(closed, selected, &prefix, &path)?;
    let module = ModuleIdentity {
        root_directory: if selected.directory.is_empty() {
            ".".into()
        } else {
            selected.directory.into()
        },
        path: selected.module_path.into(),
        definition: SourceIdentity {
            path: path.clone(),
            sha256: sha256(definition),
        },
        packages: inventory
            .packages
            .into_iter()
            .map(|(import_path, directory)| Package {
                import_path,
                directory,
            })
            .collect(),
    };
    let context = Context {
        package_path: selected.entry_path.into(),
        go_version: "go1.22".into(),
        target_os: selected.target_os.into(),
        target_arch: selected.target_arch.into(),
        source_inventory: inventory.identities,
    };
    let wire = serde_json::to_vec(&WireRequest {
        request: Request {
            schema_version: 3,
            package_path: selected.entry_path,
            go_version: "go1.22",
            target_os: selected.target_os,
            target_arch: selected.target_arch,
            files: inventory.wire,
        },
        build_context: &build_context,
        module: WireModule {
            root_directory: &module.root_directory,
            path: &module.path,
            definition: RequestFile {
                path: &path,
                sha256: module.definition.sha256.clone(),
                source_base64: STANDARD.encode(definition),
            },
            packages: &module.packages,
        },
        type_comparison: selected.comparison,
    })
    .map_err(|_| GoObservationError::WireEncoding)?;
    if wire.len() > MAX_WIRE {
        return Err(GoObservationError::ResourceLimit);
    }
    let context_bytes = serde_json::to_vec(&WireContext {
        source_context: &context,
        build_context: &build_context,
        module: &module,
    })
    .map_err(|_| GoObservationError::WireEncoding)?;
    let base = seal_go_request(
        closed,
        pin,
        inventory.files,
        context,
        (wire, context_bytes),
        "fortress-go-module-observation-input-v3",
    )?;
    Ok(GoModuleRequest {
        base,
        build_context,
        module,
        comparison: selected.comparison,
        owners: inventory.owners,
    })
}

#[derive(Clone, Copy)]
struct DependencyFacts<'a> {
    status: &'a Status,
    selection: &'a [Selection],
    observed_packages: &'a [Facts],
    provenance: &'a serde_json::Value,
    binding_sha256: &'a str,
    response_sha256: &'a str,
}
impl GoModuleRequest<'_> {
    pub(crate) fn dependency_paths(&self) -> impl Iterator<Item = &str> {
        self.base
            .context
            .source_inventory
            .iter()
            .map(|file| file.path.as_str())
    }

    pub(crate) fn dependency_context(&self) -> &str {
        &self.base.binding_sha256
    }

    pub(crate) fn project_dependencies(
        &self,
        input: &ImplementationObservationInput,
        expected: NativeDependencyContext<'_>,
        receipt: &GoNativeModuleObservation,
        inspect: impl FnOnce(
            &crate::implementation_observation::ObservedImplementation,
        ) -> Result<(), GoObservationError>,
    ) -> Result<Option<serde_json::Value>, GoObservationError> {
        self.project_dependencies_from(
            input,
            expected,
            DependencyFacts {
                status: &receipt.observation.status,
                selection: &receipt.observation.selection,
                observed_packages: &receipt.observation.observed_packages,
                provenance: &receipt.provenance,
                binding_sha256: &receipt.binding_sha256,
                response_sha256: &receipt.response_sha256,
            },
            inspect,
        )
    }

    fn project_dependencies_from(
        &self,
        input: &ImplementationObservationInput,
        expected: NativeDependencyContext<'_>,
        facts: DependencyFacts<'_>,
        inspect: impl FnOnce(
            &crate::implementation_observation::ObservedImplementation,
        ) -> Result<(), GoObservationError>,
    ) -> Result<Option<serde_json::Value>, GoObservationError> {
        let DependencyFacts {
            status,
            selection,
            observed_packages,
            provenance,
            binding_sha256,
            response_sha256,
        } = facts;
        if *status != Status::Observed {
            return Ok(None);
        }
        let context = NativeDependencyContext {
            snapshot_fingerprint: provenance["source_fingerprint"]
                .as_str()
                .ok_or(GoObservationError::InvalidResponse)?,
            source_view_sha256: provenance["source_view_sha256"]
                .as_str()
                .ok_or(GoObservationError::InvalidResponse)?,
            authority_sha256: provenance["authority_sha256"]
                .as_str()
                .ok_or(GoObservationError::InvalidResponse)?,
            context_sha256: binding_sha256,
        };
        let mut selected = BTreeMap::new();
        let mut packages = BTreeMap::<&str, Vec<NativeDependencyFile<'_>>>::new();
        for file in selection
            .iter()
            .filter(|file| file.disposition == Disposition::SelectedGoSource)
        {
            let identity = NativeDependencyFile {
                path: &file.path,
                sha256: &file.sha256,
            };
            let package = self
                .owners
                .get(file.path.as_str())
                .ok_or(GoObservationError::InvalidResponse)?;
            packages.entry(package).or_default().push(identity);
            selected.insert(file.path.as_str(), identity);
        }
        let mut endpoints = Vec::new();
        for import in observed_packages
            .iter()
            .flat_map(|package| &package.imports)
        {
            let file = *selected
                .get(import.span.path.as_str())
                .ok_or(GoObservationError::InvalidResponse)?;
            // Export-only packages have no authored Fortress Module endpoint.
            if import.standard_library {
                continue;
            }
            let target = packages
                .get(import.target_package.as_str())
                .ok_or(GoObservationError::InvalidResponse)?;
            endpoints.push(NativeDependencyEndpoint {
                occurrence: NativeDependencyOccurrence {
                    file,
                    start_byte: import.span.start_byte,
                    end_byte: import.span.end_byte,
                    reference: &import.target_package,
                },
                target: NativeDependencyTarget::GoClosedPackage(target),
            });
        }
        let admitted = NativeDependencyBatch {
            language: NativeDependencyLanguage::Go,
            context,
            observation_sha256: response_sha256,
            endpoints: &endpoints,
        };
        let report =
            adapt_native_dependencies(input, expected, &admitted).map_err(|error| match error {
                crate::implementation_observation::NativeDependencyAdapterError::ResourceLimit => {
                    GoObservationError::ResourceLimit
                }
                _ => GoObservationError::InvalidResponse,
            })?;
        inspect(report.observation())?;
        serde_json::to_value(report)
            .map(Some)
            .map_err(|_| GoObservationError::WireEncoding)
    }

    pub(crate) fn request_bytes(&self) -> &[u8] {
        self.base.request_bytes()
    }

    pub(crate) fn verify(
        &self,
        launched: &GoCollectorPin<'_>,
        stdout: &[u8],
    ) -> Result<GoNativeModuleObservation, GoObservationError> {
        let line = self.base.verify_transport(launched, stdout)?;
        let answer: Response =
            parse_strict_json_bytes(line).map_err(|_| GoObservationError::InvalidResponse)?;
        if answer.schema_version != 3
            || answer.producer != PRODUCER
            || answer
                .observed_packages
                .iter()
                .flat_map(|package| &package.calls)
                .any(|call| {
                    call.caller_kind.is_some()
                        || call.caller_declaration.is_some()
                        || call.caller_body.is_some()
                })
            || answer.go_toolchain != self.base.pin.go_toolchain
            || answer.request_sha256 != self.base.request_sha256
            || !answer
                .limitations
                .iter()
                .map(String::as_str)
                .eq(LIMITATIONS)
        {
            return Err(GoObservationError::InvalidResponse);
        }
        if answer.context.is_none()
            && answer.context_sha256.is_none()
            && answer.build_context.is_none()
            && answer.module.is_none()
            && answer.selection.is_empty()
            && answer.observed_packages.is_empty()
            && answer.type_comparison.is_none()
        {
            if answer.status == Status::ResourceLimit
                && answer
                    .diagnostic
                    .as_ref()
                    .is_some_and(|d| d.code == "RESPONSE_BYTE_LIMIT" && d.span.is_none())
            {
                return Err(GoObservationError::ResourceLimit);
            }
            if answer.status == Status::Unsupported
                && answer
                    .diagnostic
                    .as_ref()
                    .is_some_and(|d| d.code == "UNADMITTED_CUSTOM_BUILD_TAG" && d.span.is_none())
            {
                return Err(GoObservationError::UnsupportedContext);
            }
        }
        if answer.context.as_ref() != Some(&self.base.context)
            || answer.context_sha256.as_deref() != Some(self.base.context_sha256.as_str())
            || answer.build_context.as_ref() != Some(&self.build_context)
            || answer.module.as_ref() != Some(&self.module)
            || answer.status == Status::InvalidRequest
        {
            return Err(GoObservationError::InvalidResponse);
        }
        let selected = self.verify_selection(&answer.selection, false)?;
        if answer.status == Status::Observed {
            self.verify_facts(&answer, &selected, true, false)?;
        } else {
            self.verify_refusal(&answer, &selected)?;
        }
        Ok(GoNativeModuleObservation {
            schema: SCHEMA,
            schema_version: 3,
            binding_sha256: self.base.binding_sha256.clone(),
            response_sha256: sha256(stdout),
            provenance: self.base.provenance.clone(),
            observation: answer,
        })
    }

    fn verify_selection<'a>(
        &self,
        inventory: &'a [Selection],
        allow_generated: bool,
    ) -> Result<BTreeSet<&'a str>, GoObservationError> {
        if inventory.len() != self.base.context.source_inventory.len() {
            return Err(GoObservationError::InvalidResponse);
        }
        let mut selected = BTreeSet::new();
        for (entry, admitted) in inventory.iter().zip(&self.base.context.source_inventory) {
            if matches!(
                entry.disposition,
                Disposition::DependencyContextRequired | Disposition::CgoContextUnsupported
            ) {
                return Err(GoObservationError::InvalidResponse);
            }
            let legal = if entry.disposition == Disposition::UnvisitedModulePackage {
                entry.native_match.is_none()
            } else {
                entry.disposition.agrees(
                    entry.native_match,
                    entry.path.ends_with("_test.go"),
                    self.build_context.test_mode,
                )
            };
            if entry.generated.is_some_and(|marked| {
                !marked
                    || !allow_generated
                    || !matches!(
                        entry.disposition,
                        Disposition::SelectedGoSource
                            | Disposition::ProductionTestExcluded
                            | Disposition::ExcludedByNameOrConstraint
                            | Disposition::TestContextRequired
                    )
            }) || !legal
                || admitted.path != entry.path
                || admitted.sha256 != entry.sha256
            {
                return Err(GoObservationError::InvalidResponse);
            }
            if entry.disposition == Disposition::SelectedGoSource {
                selected.insert(entry.path.as_str());
            }
        }
        Ok(selected)
    }

    fn verify_facts(
        &self,
        answer: &Response,
        selected: &BTreeSet<&str>,
        require_entry_reachability: bool,
        allow_standard_library: bool,
    ) -> Result<(), GoObservationError> {
        let packages = &answer.observed_packages;
        let entry_path = self.base.context.package_path.as_str();
        if answer.diagnostic.is_some()
            || packages.len() > self.module.packages.len()
            || !packages
                .windows(2)
                .all(|pair| pair[0].import_path < pair[1].import_path)
            || answer
                .selection
                .iter()
                .any(|row| row.disposition.failure().is_some())
            || packages
                .iter()
                .map(|p| p.calls.len() + p.declarations.len() + p.state_accesses.len())
                .sum::<usize>()
                > MAX_RECORDS
            || packages.iter().map(|p| p.imports.len()).sum::<usize>() > MAX_IMPORTS
        {
            return Err(GoObservationError::InvalidResponse);
        }
        let observed: BTreeMap<_, _> = packages
            .iter()
            .map(|p| (p.import_path.as_str(), p))
            .collect();
        let selected_packages: BTreeSet<_> = selected
            .iter()
            .map(|path| self.owners[*path].as_str())
            .collect();
        if !observed.keys().copied().eq(selected_packages)
            || !observed.contains_key(entry_path)
            || answer.selection.iter().any(|row| {
                observed.contains_key(self.owners[row.path.as_str()].as_str())
                    == (row.disposition == Disposition::UnvisitedModulePackage)
            })
        {
            return Err(GoObservationError::InvalidResponse);
        }
        for package in packages {
            self.verify_package(package, &observed, selected, allow_standard_library)?;
        }
        let mut reachable = BTreeSet::new();
        if require_entry_reachability
            && (!walk_package_graph(entry_path, &observed, &mut BTreeSet::new(), &mut reachable)
                || reachable.len() != observed.len())
        {
            return Err(GoObservationError::InvalidResponse);
        }
        let calls: Vec<_> = packages
            .iter()
            .flat_map(|p| p.calls.iter().map(ModuleCall::observed))
            .collect();
        self.base
            .verify_record_lists(packages.iter().flat_map(|p| &p.declarations), &calls)?;
        self.verify_comparison(answer.type_comparison.as_ref(), selected)
    }

    fn verify_state_accesses(&self, package: &Facts) -> Result<(), GoObservationError> {
        let declarations = package
            .declarations
            .iter()
            .map(|decl| ((decl.span.path.as_str(), decl.span.start_byte), decl))
            .collect::<BTreeMap<_, _>>();
        let variables = package
            .source_declarations
            .iter()
            .flatten()
            .filter(|decl| decl.kind == "VARIABLE")
            .map(|decl| (&decl.span, decl.name.as_str()))
            .collect::<BTreeMap<_, _>>();
        let mut sites = BTreeSet::new();
        let mut exits = BTreeSet::new();
        let mut literals = BTreeMap::new();
        for target in package
            .calls
            .iter()
            .filter_map(|call| call.literal_target.as_ref())
        {
            if literals
                .insert(&target.declaration, &target.body)
                .is_some_and(|old| old != &target.body)
            {
                return Err(GoObservationError::InvalidResponse);
            }
        }
        for access in &package.state_accesses {
            let path = access.field.path.as_str();
            let mut enclosing = declarations
                .range((path, 0)..(path, access.field.start_byte))
                .rev();
            let caller = enclosing
                .next()
                .map(|(_, decl)| *decl)
                .filter(|decl| decl.implementation == Implementation::SourceBody)
                .ok_or(GoObservationError::InvalidResponse)?;
            if caller.span != access.caller
                && (caller.span.end_byte >= access.caller.start_byte
                    || literals.get(&access.caller).copied() != Some(&access.body)
                    || access.exit_bool.is_some()
                    || access.receiver_stores.is_some())
            {
                return Err(GoObservationError::InvalidResponse);
            }
            let source = self
                .base
                .files
                .get(path)
                .ok_or(GoObservationError::InvalidResponse)?;
            let base = access.verify_site(source, caller.receiver_type.as_deref())?;
            if !sites.insert(&access.field)
                || base != self.base.span(&access.root)?
                || (access.exit_bool.is_some() && !exits.insert((&access.caller, &access.name)))
            {
                return Err(GoObservationError::InvalidResponse);
            }
            if access.receiver {
                if caller.kind != DeclarationKind::Method
                    || access.root.end_byte >= caller.span.start_byte
                    || enclosing
                        .next()
                        .is_some_and(|(_, prev)| prev.span.end_byte > access.root.start_byte)
                {
                    return Err(GoObservationError::InvalidResponse);
                }
            } else if variables.get(&access.root).copied() != Some(base) {
                return Err(GoObservationError::InvalidResponse);
            }
        }
        StateAccess::verify_store_bounds(package)
    }

    fn verify_literal_target(
        &self,
        call: &ModuleCall,
        allow_native: bool,
    ) -> Result<(), GoObservationError> {
        let invalid = GoObservationError::InvalidResponse;
        let literal = matches!(call.resolution, Resolution::StaticFunctionLiteral);
        let Some(target) = &call.literal_target else {
            return if literal { Err(invalid) } else { Ok(()) };
        };
        let Some(scope) = &call.caller_body else {
            return Err(invalid);
        };
        let anchor = &target.declaration;
        let body = &target.body;
        if !literal
            || !allow_native
            || call.constant_unreachable
            || call.forwards_result
            || call.negates_result
            || call.partial_return_flow.is_some()
            || call.declaration.is_some()
            || call.declaration_package.is_some()
            || call.local_function.is_some()
            || call.standard_function.is_some()
            || anchor.path != scope.path
            || body.path != scope.path
            || anchor.start_byte <= scope.start_byte
            || anchor.end_byte >= body.start_byte
            || body.end_byte >= scope.end_byte
            || self.base.span(anchor)? != "func"
        {
            return Err(invalid);
        }
        let text = self.base.span(body)?;
        if !text.starts_with('{') || !text.ends_with('}') {
            return Err(invalid);
        }
        match (&target.variable, &call.name) {
            (Some(id), Some(name))
                if display_name(name)
                    && id.path == scope.path
                    && body.end_byte <= call.span.start_byte
                    && call.span.start_byte <= id.start_byte
                    && id.end_byte < call.span.end_byte
                    && self.base.span(id)? == name =>
            {
                Ok(())
            }
            (None, None)
                if call.span.start_byte <= anchor.start_byte
                    && body.end_byte < call.span.end_byte =>
            {
                Ok(())
            }
            _ => Err(invalid),
        }
    }

    fn verify_package_calls(
        &self,
        package: &Facts,
        allow_standard_library: bool,
    ) -> Result<(), GoObservationError> {
        for call in &package.calls {
            self.verify_literal_target(call, allow_standard_library)?;
            if matches!(call.resolution, Resolution::StaticInterfaceMethod)
                && (!allow_standard_library
                    || call.constant_unreachable
                    || call.declaration.is_none())
            {
                return Err(GoObservationError::InvalidResponse);
            }
            if (call.forwards_result || call.negates_result || call.partial_return_flow.is_some())
                && (!allow_standard_library
                    || !call.eligible_forwarder()
                    || (call.forwards_result && call.negates_result)
                    || (call.partial_return_flow.is_some()
                        && (call.forwards_result || call.negates_result)))
            {
                return Err(GoObservationError::InvalidResponse);
            }
            if call.constant_unreachable && (!allow_standard_library || call.caller_body.is_none())
            {
                return Err(GoObservationError::InvalidResponse);
            }
            let (target, local) = match (&call.standard_function, &call.local_function) {
                (None, None) => continue,
                (Some(target), None) if call.declaration.is_none() => (target, false),
                (None, Some(target))
                    if target.static_binding.is_some()
                        && call.declaration_package.as_ref() == Some(&target.package)
                        && matches!(call.resolution, Resolution::StaticFunctionValue) =>
                {
                    (target, true)
                }
                _ => return Err(GoObservationError::InvalidResponse),
            };
            let id = &target.identifier;
            let within = |span: &Span| {
                span.path == call.span.path
                    && call.span.start_byte <= span.start_byte
                    && span.end_byte < call.span.end_byte
            };
            if !allow_standard_library {
                return Err(GoObservationError::InvalidResponse);
            }
            let origin = if let Some(binding) = &target.static_binding {
                let body = call
                    .caller_body
                    .as_ref()
                    .ok_or(GoObservationError::InvalidResponse)?;
                if (!local && !matches!(call.resolution, Resolution::UnresolvedFunctionValue))
                    || !call.name.as_deref().is_some_and(display_name)
                    || !within(&binding.variable)
                    || call.name.as_deref() != Some(self.base.span(&binding.variable)?)
                    || binding.name != self.base.span(id)?
                    || id.path != call.span.path
                    || id.start_byte <= body.start_byte
                    || id.end_byte > call.span.start_byte
                {
                    return Err(GoObservationError::InvalidResponse);
                }
                body.start_byte
            } else {
                if !matches!(call.resolution, Resolution::UnresolvedDeclaration)
                    || !within(id)
                    || call.name.as_deref() != Some(self.base.span(id)?)
                {
                    return Err(GoObservationError::InvalidResponse);
                }
                call.span.start_byte
            };
            let alias = match &target.qualifier {
                Some(span)
                    if span.path == id.path
                        && origin <= span.start_byte
                        && span.end_byte < id.start_byte =>
                {
                    self.base.span(span)?
                }
                Some(_) => return Err(GoObservationError::InvalidResponse),
                None => ".",
            };
            if local && package.import_path == target.package {
                if target.qualifier.is_some() {
                    return Err(GoObservationError::InvalidResponse);
                }
                continue;
            }
            if alias == "_"
                || !package.imports.iter().any(|import| {
                    import.standard_library != local
                        && import.target_package == target.package
                        && import.span.path == call.span.path
                        && import.alias == alias
                        && import.span.end_byte < call.span.start_byte
                })
            {
                return Err(GoObservationError::InvalidResponse);
            }
        }
        Ok(())
    }
    fn verify_package(
        &self,
        package: &Facts,
        observed: &BTreeMap<&str, &Facts>,
        selected: &BTreeSet<&str>,
        allow_standard_library: bool,
    ) -> Result<(), GoObservationError> {
        let owns = |span: &Span| {
            selected.contains(span.path.as_str())
                && self.owners[span.path.as_str()] == package.import_path
        };
        let mut active = package
            .state_accesses
            .iter()
            .map(|access| (&access.caller, false))
            .collect::<BTreeMap<_, _>>();
        let mut occupied = active.keys().copied().collect::<BTreeSet<_>>();
        for c in &package.calls {
            if let Some(span) = &c.caller_declaration {
                occupied.insert(span);
                if !c.constant_unreachable {
                    active.entry(span).and_modify(|ok| *ok = false).or_insert(
                        c.forwards_result
                            || c.partial_return_flow
                                == Some(crate::program_semantics::native_graph::ReturnUse::Direct),
                    );
                }
            }
        }
        if !display_name(&package.package_name)
            || package.package_name == "main"
            || package.declarations.iter().any(|d| {
                !owns(&d.span)
                    || (d.linear_return.is_some()
                        && (d.declared_signature != "func() bool"
                            || match d.constant_bool_return {
                                Some(_) => active.contains_key(&d.span),
                                None => active.get(&d.span) != Some(&true),
                            }))
                    || ((d.linear_return.is_some()
                        || d.constant_bool_return.is_some()
                        || d.effect_free_body.is_some())
                        && (!allow_standard_library
                            || d.kind != DeclarationKind::Function
                            || d.implementation != Implementation::SourceBody
                            || d.receiver_type.is_some()))
                    || (d.constant_bool_return.is_some() && d.declared_signature != "func() bool")
                    || (d.effect_free_body.is_some() && occupied.contains(&d.span))
            })
            || package.calls.iter().any(|c| {
                !owns(&c.span)
                    || match (&c.declaration, &c.declaration_package) {
                        (Some(site), Some(owner)) => {
                            !selected.contains(site.path.as_str())
                                || self.owners[site.path.as_str()] != *owner
                        }
                        (None, None) => false,
                        _ => true,
                    }
            })
        {
            return Err(GoObservationError::InvalidResponse);
        }
        if !package.state_accesses.is_empty() {
            if !allow_standard_library {
                return Err(GoObservationError::InvalidResponse);
            }
            self.verify_state_accesses(package)?;
        }
        self.verify_package_calls(package, allow_standard_library)?;
        let mut sites = BTreeSet::new();
        for row in &package.imports {
            let text = self.base.span(&row.span)?;
            let lexical = text
                .strip_prefix('"')
                .and_then(|raw| raw.strip_suffix('"'))
                .or_else(|| {
                    text.strip_prefix(char::from(96))
                        .and_then(|raw| raw.strip_suffix(char::from(96)))
                });
            if !owns(&row.span)
                || !sites.insert(&row.span)
                || !(if row.standard_library {
                    allow_standard_library
                        && !observed.contains_key(row.target_package.as_str())
                        && portable_ascii_path(&row.target_package)
                        && !row.target_package.contains('.')
                        && !row.target_package.split('/').any(reserved)
                } else {
                    observed.contains_key(row.target_package.as_str())
                })
                || row.target_package == package.import_path
                || lexical != Some(row.target_package.as_str())
                || !(row.alias == "." || display_name(&row.alias))
            {
                return Err(GoObservationError::InvalidResponse);
            }
        }
        Ok(())
    }

    fn verify_comparison(
        &self,
        result: Option<&Comparison>,
        selected: &BTreeSet<&str>,
    ) -> Result<(), GoObservationError> {
        match (self.comparison, result) {
            (None, None) => Ok(()),
            (Some(request), Some(row))
                if (&request.left, &request.right) == (&row.left, &row.right) =>
            {
                for (selector, source) in [
                    (&row.left, &row.left_source),
                    (&row.right, &row.right_source),
                ] {
                    if !selected.contains(source.path.as_str())
                        || self.owners[source.path.as_str()] != selector.package_path
                        || self.base.span(source)? != selector.name
                    {
                        return Err(GoObservationError::InvalidResponse);
                    }
                }
                Ok(())
            }
            _ => Err(GoObservationError::InvalidResponse),
        }
    }

    fn verify_refusal(
        &self,
        answer: &Response,
        selected: &BTreeSet<&str>,
    ) -> Result<(), GoObservationError> {
        let diag = answer
            .diagnostic
            .as_ref()
            .ok_or(GoObservationError::InvalidResponse)?;
        if !answer.observed_packages.is_empty() || answer.type_comparison.is_some() {
            return Err(GoObservationError::InvalidResponse);
        }
        let mut file_failures = answer
            .selection
            .iter()
            .filter_map(|row| row.disposition.failure());
        if let Some(first) = file_failures.next() {
            return if file_failures.next().is_none()
                && first.0 == answer.status
                && first.1 == diag.code
                && diag.span.is_none()
            {
                Ok(())
            } else {
                Err(GoObservationError::InvalidResponse)
            };
        }
        match (&answer.status, diag.code.as_str()) {
            (Status::InvalidSource, "TYPE_CHECK_REJECTED" | "INVALID_GO_IMPORT")
            | (
                Status::Unsupported,
                "CGO_CONTEXT_UNSUPPORTED"
                | "RELATIVE_IMPORT_UNSUPPORTED"
                | "EXTERNAL_IMPORT_UNSUPPORTED"
                | "PACKAGE_DIRECTORY_CONTEXT_UNSUPPORTED"
                | "MISSING_LOCAL_PACKAGE",
            ) => {
                if let Some(span) = &diag.span {
                    if !selected.contains(span.path.as_str()) {
                        return Err(GoObservationError::InvalidResponse);
                    }
                    self.base.span(span)?;
                }
            }
            (Status::Unsupported, "TYPE_IDENTITY_UNAVAILABLE")
                if self.comparison.is_some() && diag.span.is_none() => {}
            (Status::InvalidSource, "CYCLIC_LOCAL_IMPORT")
            | (
                Status::Unsupported,
                "MAIN_PACKAGE_UNSUPPORTED"
                | "NO_TARGET_PACKAGE_SOURCE"
                | "GO_UNRESOLVED_DECLARATION",
            )
            | (Status::ResourceLimit, "MODULE_IMPORT_COUNT_LIMIT" | "GO_OBSERVATION_LIMIT")
                if diag.span.is_none() => {}
            _ => return Err(GoObservationError::InvalidResponse),
        }
        Ok(())
    }
}

fn walk_package_graph<'a>(
    package: &'a str,
    observed: &BTreeMap<&'a str, &'a Facts>,
    active: &mut BTreeSet<&'a str>,
    reached: &mut BTreeSet<&'a str>,
) -> bool {
    if reached.contains(package) {
        return true;
    }
    if !active.insert(package) {
        return false;
    }
    let valid = observed.get(package).is_some_and(|facts| {
        facts
            .imports
            .iter()
            .filter(|row| !row.standard_library)
            .all(|row| walk_package_graph(&row.target_package, observed, active, reached))
    });
    active.remove(package);
    reached.insert(package);
    valid
}
