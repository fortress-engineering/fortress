//! Language-neutral executable graph facts from verified native frontends.

use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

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
    /// Independently selected test declaration receipt, absent for production.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub test_source_ref: Option<String>,
    /// Pinned driver, analysis worker and exact selected test file evidence.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub test_body_ref: Option<String>,
    /// Production predicate proving a selected test's only reachable path returns normally.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub test_predicate: Option<String>,
    /// Exactly one return of a constant or the sole bound call, without other operations.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub linear_return: bool,
    /// The compiler covered the entire body and proved an empty effect bound.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub effect_free_body: bool,
    /// Exact Boolean result of a compiler-constant return in a nullary function.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub constant_bool_return: Option<bool>,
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
    /// Direct Boolean fields keyed by source name. Absence means the
    /// frontend did not supply this inventory. No operation is implied.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub boolean_fields: Option<BTreeMap<String, NativeGraphSpan>>,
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

/// How a Boolean value reaches one normal return, without a whole-result guarantee.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Deserialize, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ReturnUse {
    /// The value is returned unchanged.
    Direct,
    /// The value is complemented.
    Negated,
    /// A private local write and load.
    Local,
    /// The same constant index on a private slice.
    Slice,
    /// The same string key on a private map.
    Map,
    /// A single buffered send and receive.
    Channel,
    /// One private atomic store and load.
    Atomic,
}

/// One exact native call site with explicit resolution state.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct NativeGraphCall {
    /// The compiler proved this invocation produces the complete caller result unchanged.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub forwards_result: bool,
    /// The sole result is the Boolean complement of this invocation.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub negates_result: bool,
    /// Explicit use at a return without a whole-result guarantee.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub partial_return_flow: Option<ReturnUse>,
    /// All observed SSA instances are excluded by constant branches.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub constant_unreachable: bool,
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

impl NativeGraphCall {
    pub(crate) fn returns_through_storage(&self) -> bool {
        matches!(
            self.partial_return_flow,
            Some(
                ReturnUse::Local
                    | ReturnUse::Slice
                    | ReturnUse::Map
                    | ReturnUse::Channel
                    | ReturnUse::Atomic
            )
        )
    }

    // In f().g(), two calls start at f. Both graph and affected identities
    // must distinguish the spans without rekeying ordinary historical sites.
    pub(crate) fn shared_starts<'a>(
        sites: impl Iterator<Item = (&'a str, usize)>,
    ) -> BTreeSet<(&'a str, usize)> {
        let mut seen = BTreeSet::new();
        sites.filter(|&site| !seen.insert(site)).collect()
    }

    pub(crate) const fn transfers_boolean(&self) -> bool {
        self.forwards_result || self.negates_result
    }
}

impl NativeGraphSymbol {
    /// Trace complete native Boolean transfers and compose their polarity. Cycles, missing
    /// declarations and the caller's depth bound leave the result unknown.
    pub(crate) fn boolean_return_chain<'a>(
        &'a self,
        symbols: &BTreeMap<&str, &'a Self>,
        transfers: &BTreeMap<&str, (&str, bool)>,
        depth: usize,
    ) -> (Vec<&'a Self>, Option<bool>) {
        let mut negated = false;
        let mut path = vec![self];
        let mut current = self;
        while current.constant_bool_return.is_none() && path.len() < depth {
            let Some(&(id, invert)) = transfers.get(current.id.as_str()) else {
                break;
            };
            let Some(&next) = symbols.get(id) else {
                break;
            };
            if path.iter().any(|s| s.id == next.id) {
                break;
            }
            negated ^= invert;
            path.push(next);
            current = next;
        }
        (
            path,
            current.constant_bool_return.map(|value| value ^ negated),
        )
    }
}

impl NativeLanguageGraph {
    /// Admitted complete bodies containing only constant receiver stores.
    /// The frontend binds the count to the first possible dereference.
    pub(crate) fn receiver_store_bodies(&self) -> impl Iterator<Item = &str> {
        self.state_accesses
            .iter()
            .filter(|a| a.receiver_stores.is_some())
            .map(|a| a.symbol.as_str())
    }

    /// The frontend must close the whole selected file before its test
    /// functions can support a favorable architecture coverage decision.
    pub(crate) fn closed_test_files(&self) -> BTreeSet<&str> {
        let mut paths = BTreeMap::new();
        for symbol in self.symbols.iter().filter(|s| s.test_source_ref.is_some()) {
            let closed = symbol.kind == "TEST_FUNCTION"
                && symbol.has_body
                && symbol.test_body_ref.is_some()
                && symbol.effect_free_body;
            *paths
                .entry(symbol.declaration.path.as_str())
                .or_insert(true) &= closed;
        }
        paths
            .into_iter()
            .filter_map(|(path, closed)| closed.then_some(path))
            .collect()
    }

    /// Keep source references for architecture checks even when effects cannot flow.
    pub fn effect_calls(&self) -> impl Iterator<Item = &NativeGraphCall> {
        self.calls.iter().filter(|call| !call.constant_unreachable)
    }

    pub(crate) fn execution_provenance(
        &self,
        symbol: &NativeGraphSymbol,
    ) -> super::ExecutionProvenance {
        match self.language.as_str() {
            "go" if symbol.test_source_ref.is_some() => super::ExecutionProvenance::TestOnly,
            "go" => super::ExecutionProvenance::ProductionCapable,
            _ => super::ExecutionProvenance::Unknown,
        }
    }
}

/// Field access supported by a compiler memory operation and an exact source binding.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct NativeStateAccess {
    /// The receiver field has the compiler's Boolean type.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub boolean_field: Option<bool>,
    /// Final receiver value on normal return under the admitted SSA conditions.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_bool: Option<bool>,
    /// First dereference in a closed body consisting solely of these receiver stores.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receiver_stores: Option<usize>,
    /// Executable symbol containing the access.
    pub symbol: String,
    /// Declaration of the accessed storage or receiver.
    pub root: NativeGraphSpan,
    /// Native field name.
    pub field: String,
    /// Physical selector identifier.
    pub site: NativeGraphSpan,
    /// True for the current method receiver, false for owned storage.
    pub receiver: bool,
    /// Observed load.
    pub read: bool,
    /// Observed store.
    pub write: bool,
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
    /// Positive memory evidence. An empty inventory does not prove purity.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub state_accesses: Vec<NativeStateAccess>,
    /// Complete observed call inventory, including unresolved sites.
    pub calls: Vec<NativeGraphCall>,
    /// Shared deterministic topology over proven static edges.
    pub call_topology: CallTopology,
    /// Scope limits that the frontend cannot establish.
    pub limitations: Vec<String>,
}

pub(crate) const GO_FUNCTION_PREFIX: &str = "go_function:v1:";

// Use compiler identities directly. Exact graph IDs include the source digest,
// so authors cannot put those IDs into the same source view they identify.
pub(crate) fn go_function_index(
    psm: &super::ProgramSemanticModel,
) -> BTreeMap<String, Option<&NativeGraphSymbol>> {
    let mut index = BTreeMap::new();
    for graph in psm
        .native_graphs()
        .into_iter()
        .flatten()
        .filter(|graph| graph.language == "go")
    {
        for symbol in &graph.symbols {
            if !symbol.has_body
                || !matches!(symbol.kind.as_str(), "FUNCTION" | "METHOD")
                || symbol.name == "_"
                || (symbol.receiver_type.is_none() && symbol.name == "init")
            {
                continue;
            }
            let receiver = symbol.receiver_type.as_deref().unwrap_or_default();
            if symbol.package.contains('#') || receiver.contains('#') || symbol.name.contains('#') {
                continue;
            }
            let reference = format!(
                "{GO_FUNCTION_PREFIX}{}#{receiver}#{}",
                symbol.package, symbol.name
            );
            index
                .entry(reference)
                .and_modify(|value| *value = None)
                .or_insert(Some(symbol));
        }
    }
    index
}

// A compiler command contributes operations independently of a workspace graph.
// Unknown operands remain separate from explicit nil and allocated values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PointerOrigin {
    Allocation,
    Nil,
    Unknown,
}

#[derive(Debug)]
pub(crate) struct NativePointerOperation {
    pub group: String,
    pub ordinal: usize,
    pub path: String,
    pub line: u32,
    pub column: u32,
    pub operation: String,
    pub origin: PointerOrigin,
}

#[derive(Debug)]
pub(crate) struct NativePointerObservations {
    pub evidence: String,
    pub binding: String,
    pub groups: usize,
    pub unlocated: usize,
    pub generated: usize,
    pub operations: Vec<NativePointerOperation>,
}
