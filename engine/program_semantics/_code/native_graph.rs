//! Language-neutral executable graph facts from verified native frontends.

use serde::Serialize;

use super::CallTopology;

/// One physical source occurrence in a native executable graph.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct NativeGraphSpan {
    /// Repository-relative source file.
    pub path: String,
    /// First byte of the occurrence.
    pub start_byte: usize,
    /// Exclusive final byte.
    pub end_byte: usize,
    /// One-based physical source line.
    pub start_line: usize,
    /// One-based byte column.
    pub start_byte_column: usize,
}

/// One native package observed in the exact selected build context.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct NativeGraphPackage {
    /// Compiler package identity.
    pub import_path: String,
    /// Native module identity owning the package.
    pub native_module: String,
    /// Selected physical source files.
    pub source_files: Vec<String>,
}

/// One function, method, closure, or initializer in a verified native graph.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct NativeGraphSymbol {
    /// Exact-snapshot deterministic symbol identity.
    pub id: String,
    /// Compiler package identity.
    pub package: String,
    /// Governing Fortress Module identity.
    pub fortress_module: String,
    /// Native declaration name, or a synthetic scope name.
    pub name: String,
    /// Native executable category.
    pub kind: String,
    /// Native declared signature when available.
    pub signature: Option<String>,
    /// Compiler-qualified receiver type for native method declarations.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receiver_type: Option<String>,
    /// Physical declaration or synthetic scope source.
    pub declaration: NativeGraphSpan,
    /// True only for observed source bodies or syntactic initialization scopes.
    pub has_body: bool,
}

/// One compiler-bound top-level source declaration in a native package.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct NativeGraphDeclaration {
    /// Exact-snapshot declaration identity.
    pub id: String,
    /// Compiler package identity.
    pub package: String,
    /// Governing Fortress Module identity.
    pub fortress_module: String,
    /// Authored declaration name.
    pub name: String,
    /// Type, constant, or variable category.
    pub kind: String,
    /// Type alias, struct, interface, or other type form when applicable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub type_form: Option<String>,
    /// Compiler-qualified Go type string.
    pub type_string: String,
    /// Go package export status reported by the pinned native frontend.
    pub exported: bool,
    /// Exact identifier occurrence.
    pub declaration: NativeGraphSpan,
}

/// A compiler-resolved standard function outside the local executable inventory.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct NativeStandardFunction {
    /// Canonical import path independent of local aliases.
    pub package: String,
    /// Native package-level function name.
    pub name: String,
    /// Selected compiler target.
    pub target: String,
    /// Exact library export set used for type checking.
    pub export_set_ref: String,
}

/// One exact native call site with explicit resolution state.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct NativeGraphCall {
    /// Exact-snapshot deterministic call identity.
    pub id: String,
    /// Enclosing executable identity.
    pub caller: String,
    /// Statically resolved local declaration, if proven.
    pub callee: Option<String>,
    /// Positive external binding. No workspace body is implied.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub standard_function: Option<NativeStandardFunction>,
    /// Native resolution classification.
    pub resolution: String,
    /// Invocation mode such as ordinary, deferred, or concurrent.
    pub activation: String,
    /// Physical call occurrence.
    pub site: NativeGraphSpan,
}

impl NativeLanguageGraph {
    pub(crate) fn execution_provenance(&self) -> super::ExecutionProvenance {
        // Go workspace admission rejects SelectedGoSource for every Test file.
        // Separate Test inventories never enter this executable graph.
        match self.language.as_str() {
            "go" => super::ExecutionProvenance::ProductionCapable,
            _ => super::ExecutionProvenance::Unknown,
        }
    }
}

/// Exact source-bound graph from one qualified language frontend.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct NativeLanguageGraph {
    /// Language identifier.
    pub language: String,
    /// Exact native receipt binding.
    pub receipt_binding_sha256: String,
    /// Exact native response identity.
    pub response_sha256: String,
    /// Native compiler toolchain identifier.
    pub toolchain: String,
    /// Compiler package inventory.
    pub packages: Vec<NativeGraphPackage>,
    /// Executable declaration and scope inventory.
    pub symbols: Vec<NativeGraphSymbol>,
    /// Compiler-bound top-level noncallable declarations in v8 and later Go receipts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_declarations: Option<Vec<NativeGraphDeclaration>>,
    /// Complete observed call inventory, including unresolved sites.
    pub calls: Vec<NativeGraphCall>,
    /// Shared deterministic topology over proven static edges.
    pub call_topology: CallTopology,
    /// Scope limits that the frontend cannot establish.
    pub limitations: Vec<String>,
}
