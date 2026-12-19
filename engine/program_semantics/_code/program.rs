//! Canonical language-neutral Program Semantic Model.
//!
//! The PSM records implementation facts only. It does not modify the CCG,
//! infer Intended BFG checkpoints, or claim function correctness.

#[path = "analysis_context.rs"]
mod analysis_context;
#[path = "go_observation.rs"]
pub(crate) mod go_observation;
#[path = "graph.rs"]
mod graph;
#[path = "model_digest.rs"]
mod model_digest;
/// Exact native scalar bodies awaiting integration into a versioned model.
#[path = "native_body.rs"]
pub mod native_body;
#[path = "native_graph.rs"]
pub mod native_graph;

/// Scoped native callable declaration and exact body links.
#[path = "native_callable.rs"]
pub mod native_callable;

/// Exact Python scalar worker request and response binding.
#[path = "python_scalar.rs"]
pub mod python_scalar;
#[path = "reachability.rs"]
mod reachability;
#[path = "rust.rs"]
mod rust;
#[path = "semantic_identity.rs"]
mod semantic_identity;

pub(crate) use model_digest::ModelDigestMemo;

pub use analysis_context::{
    ContextKnowledge, GeneratedInput, ProgramContext, ProgramContextError, ProgramPackageContext,
};
pub use semantic_identity::{
    RUST_OPERATION_SITE_IDENTITY_ALGORITHM, RUST_OPERATION_SITE_IDENTITY_VERSION,
    RUST_SYMBOL_IDENTITY_ALGORITHM, RUST_SYMBOL_IDENTITY_VERSION, rust_operation_site_id,
};

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::{self, Display, Formatter};
use std::marker::PhantomData;
use std::rc::Rc;

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::implementation_observation::{
    ImplementationObservationError, ImplementationObservationInput,
};

/// Registered PSM v6 schema identity.
pub const PROGRAM_SEMANTIC_MODEL_SCHEMA: &str = "urn:fortress:schema:v6:program-semantic-model";
/// Canonical PSM document schema version.
pub const PROGRAM_SEMANTIC_MODEL_SCHEMA_VERSION: u16 = 6;
/// Registered multilingual PSM schema, retaining the v6 Rust projection.
pub const PROGRAM_SEMANTIC_MODEL_V7_SCHEMA: &str = "urn:fortress:schema:v7:program-semantic-model";
/// Receiver-qualified multilingual PSM schema.
pub const PROGRAM_SEMANTIC_MODEL_V8_SCHEMA: &str = "urn:fortress:schema:v8:program-semantic-model";
/// Whole-workspace, receiver-qualified multilingual PSM schema.
pub const PROGRAM_SEMANTIC_MODEL_V9_SCHEMA: &str = "urn:fortress:schema:v9:program-semantic-model";
/// Compiler-bound noncallable Go declarations in the shared multilingual PSM.
pub const PROGRAM_SEMANTIC_MODEL_V10_SCHEMA: &str =
    "urn:fortress:schema:v10:program-semantic-model";
/// Semantic version of the language-neutral PSM compiler.
pub const PROGRAM_SEMANTIC_MODEL_VERSION: &str = "6.2.0";
/// Stable Rust analyzer identity.
pub const RUST_PROGRAM_ANALYZER_ID: &str = "fortress-rust-program-semantics";
/// Semantic version of supported Rust program analysis.
pub const RUST_PROGRAM_ANALYZER_VERSION: &str = "6.2.0";

/// Immutable input for one snapshot-bound PSM compilation.
#[derive(Clone, Debug)]
pub struct ProgramSemanticInput {
    project_id: Option<String>,
    observation: ImplementationObservationInput,
    testing_modules: BTreeSet<String>,
    observed_module_dependencies: BTreeSet<(String, String)>,
    selected_context: Option<SelectedProgramContext>,
    generated_inputs: ContextKnowledge<Vec<GeneratedInput>>,
}

#[derive(Clone, Debug)]
pub(crate) struct SelectedProgramContext {
    pub(crate) manifest: Option<String>,
    pub(crate) toolchain: ContextKnowledge<String>,
    pub(crate) target_identity: String,
    pub(crate) features: Vec<String>,
    pub(crate) cfg: Vec<String>,
    pub(crate) target_platform: String,
}

impl ProgramSemanticInput {
    /// Creates one complete PSM input from canonical project and observation facts.
    #[must_use]
    pub fn new(
        project_id: impl Into<String>,
        observation: ImplementationObservationInput,
        testing_modules: impl IntoIterator<Item = String>,
        observed_module_dependencies: impl IntoIterator<Item = (String, String)>,
    ) -> Self {
        Self {
            project_id: Some(project_id.into()),
            observation,
            testing_modules: testing_modules.into_iter().collect(),
            observed_module_dependencies: observed_module_dependencies.into_iter().collect(),
            selected_context: None,
            generated_inputs: ContextKnowledge::Unknown,
        }
    }

    /// Creates a PSM input for repository observation without project authority.
    #[must_use]
    pub fn observed(
        observation: ImplementationObservationInput,
        testing_modules: impl IntoIterator<Item = String>,
        observed_module_dependencies: impl IntoIterator<Item = (String, String)>,
    ) -> Self {
        Self {
            project_id: None,
            observation,
            testing_modules: testing_modules.into_iter().collect(),
            observed_module_dependencies: observed_module_dependencies.into_iter().collect(),
            selected_context: None,
            generated_inputs: ContextKnowledge::Unknown,
        }
    }

    /// Supplies a trusted selection for a target unique across all manifests.
    /// Use `with_cargo_target_context` when target names overlap.
    #[must_use]
    pub fn with_selected_context(
        mut self,
        target_identity: impl Into<String>,
        features: impl IntoIterator<Item = impl Into<String>>,
        cfg: impl IntoIterator<Item = impl Into<String>>,
        target_platform: impl Into<String>,
    ) -> Self {
        self.selected_context = Some(SelectedProgramContext {
            manifest: None,
            toolchain: ContextKnowledge::Unknown,
            target_identity: target_identity.into(),
            features: features.into_iter().map(Into::into).collect(),
            cfg: cfg.into_iter().map(Into::into).collect(),
            target_platform: target_platform.into(),
        });
        self
    }

    /// Binds a trusted host's compiler and Cargo selection to one manifest and target.
    /// Supply the complete Cargo feature set and rustc --print cfg output for this unit.
    /// Only direct feature guards on external modules select source files.
    /// The contents of each selected file remain structural.
    ///
    /// # Errors
    /// Rejects missing compiler facts, inconsistent Cargo and rustc features,
    /// empty toolchain or platform identities and nonportable manifest paths.
    /// Compilation checks that exactly one observed target matches this selection.
    pub fn with_cargo_target_context(
        self,
        manifest: &str,
        target_identity: &str,
        features: impl IntoIterator<Item = impl Into<String>>,
        cfg: impl IntoIterator<Item = impl Into<String>>,
        target_platform: &str,
        toolchain_identity: &str,
    ) -> Result<Self, ProgramSemanticError> {
        if !crate::observation::is_canonical_relative_path(manifest)
            || toolchain_identity.trim().is_empty()
            || target_platform.trim().is_empty()
        {
            return Err(ProgramSemanticError::InvalidTargetContext(
                target_identity.into(),
            ));
        }
        let mut input = self.with_selected_context(target_identity, features, cfg, target_platform);
        if let Some(selection) = &mut input.selected_context {
            if !rust::compiler_features_agree(&selection.features, &selection.cfg) {
                return Err(ProgramSemanticError::InvalidTargetContext(
                    target_identity.into(),
                ));
            }
            selection.manifest = Some(manifest.into());
            selection.toolchain = ContextKnowledge::Known(toolchain_identity.into());
        }
        Ok(input)
    }

    /// Compiles the selected Rust model and its independently collected source edges.
    /// The compiler selection affects only external modules of the bound target.
    /// All other targets remain structural. No required or allowed edge is inferred.
    ///
    /// # Errors
    /// Requires a manifest-qualified selection and a uniquely identifiable crate root.
    /// Rejects disagreement with any previously supplied dependency set.
    pub fn compile_with_cargo_observation(
        mut self,
    ) -> Result<
        (
            ProgramSemanticModel,
            crate::implementation_observation::ObservedImplementation,
        ),
        ProgramSemanticError,
    > {
        use crate::implementation_observation::{CargoModuleSelection, observe_rust_context};
        let selection = self.selected_context.as_ref().ok_or_else(|| {
            ProgramSemanticError::InvalidTargetContext(
                "missing manifest-qualified selection".into(),
            )
        })?;
        let facts = rust::analyze_cold(&self)?;
        let root = facts.selected_root.as_deref().ok_or_else(|| {
            ProgramSemanticError::UnknownTargetContext(selection.target_identity.clone())
        })?;
        let manifest = selection.manifest.as_deref().ok_or_else(|| {
            ProgramSemanticError::InvalidTargetContext(selection.target_identity.clone())
        })?;
        let context_digest = facts.program_context.digest();
        let observed = observe_rust_context(
            &self.observation,
            Some(CargoModuleSelection {
                manifest,
                root,
                features: &selection.features,
                digest: &context_digest,
            }),
        )?;
        let edges = observed
            .module_dependencies()
            .iter()
            .map(|edge| {
                (
                    edge.source_module().to_owned(),
                    edge.target_module().to_owned(),
                )
            })
            .collect();
        if !self.observed_module_dependencies.is_empty()
            && self.observed_module_dependencies != edges
        {
            return Err(ProgramSemanticError::AnalyzerDisagreement(vec![
                "selected Cargo observation differs from supplied dependencies".into(),
            ]));
        }
        self.observed_module_dependencies = edges;
        Ok((assemble_cold_model(&self, facts)?, observed))
    }

    /// Supplies exact generated inputs established by a trusted external observation.
    #[must_use]
    pub fn with_generated_inputs(
        mut self,
        inputs: impl IntoIterator<Item = GeneratedInput>,
    ) -> Self {
        self.generated_inputs = ContextKnowledge::Known(inputs.into_iter().collect());
        self
    }

    pub(crate) const fn generated_inputs(&self) -> &ContextKnowledge<Vec<GeneratedInput>> {
        &self.generated_inputs
    }

    pub(crate) const fn selected_context(&self) -> Option<&SelectedProgramContext> {
        self.selected_context.as_ref()
    }

    pub(crate) fn project_id(&self) -> Option<&str> {
        self.project_id.as_deref()
    }

    pub(crate) const fn observation(&self) -> &ImplementationObservationInput {
        &self.observation
    }

    pub(crate) const fn testing_modules(&self) -> &BTreeSet<String> {
        &self.testing_modules
    }

    pub(crate) const fn observed_module_dependencies(&self) -> &BTreeSet<(String, String)> {
        &self.observed_module_dependencies
    }
}

/// One analyzer implementation contributing facts to the PSM.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct AnalyzerDescriptor {
    id: String,
    semantic_version: String,
    language: String,
    package_authority: String,
    declaration_authority: String,
    call_resolution_authority: String,
}

/// One governed Rust package and executable target context.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct ProgramPackage {
    name: String,
    manifest: String,
    targets: Vec<ProgramTarget>,
    workspace_dependencies: Vec<String>,
    external_dependencies: Vec<String>,
}

impl ProgramPackage {
    pub(crate) fn new(
        name: String,
        manifest: String,
        mut targets: Vec<ProgramTarget>,
        mut workspace_dependencies: Vec<String>,
        mut external_dependencies: Vec<String>,
    ) -> Self {
        targets.sort();
        targets.dedup();
        workspace_dependencies.sort();
        workspace_dependencies.dedup();
        external_dependencies.sort();
        external_dependencies.dedup();
        Self {
            name,
            manifest,
            targets,
            workspace_dependencies,
            external_dependencies,
        }
    }

    /// Returns the Cargo package name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }
}

/// One Cargo target used as a Rust crate context.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct ProgramTarget {
    crate_name: String,
    kind: String,
    source_root: String,
}

impl ProgramTarget {
    pub(crate) fn new(crate_name: String, kind: String, source_root: String) -> Self {
        Self {
            crate_name,
            kind,
            source_root,
        }
    }
}

/// Executable symbol category independent of Rust syntax spelling.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutableSymbolKind {
    /// Module-level executable function.
    FreeFunction,
    /// Inherent associated function without a receiver.
    AssociatedFunction,
    /// Inherent implementation method with a receiver.
    InherentMethod,
    /// Trait method signature without an implementation body.
    TraitMethodDeclaration,
    /// Method supplied by a trait implementation.
    TraitMethodImplementation,
}

/// Whether an executable belongs to production or canonical Testing territory.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SymbolClassification {
    /// Executable owned by a production Module.
    Production,
    /// Executable owned by a CCG-identified Testing Module.
    Testing,
}

/// Structurally established Rust execution provenance for one executable symbol.
///
/// This is independent of authored Module classification and does not participate
/// in the stable semantic symbol identity.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ExecutionProvenance {
    /// No supported compilation context restricts the symbol to tests.
    ProductionCapable,
    /// The selected language frontend proves the symbol requires test compilation.
    TestOnly,
    /// Supported structure cannot safely determine execution provenance.
    Unknown,
}

/// Language-neutral source visibility classification.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SymbolVisibility {
    /// Visible only inside its immediate source scope.
    Private,
    /// Visible throughout the current crate.
    Crate,
    /// Publicly visible from the Rust crate surface.
    Public,
    /// Rust restricted visibility preserved verbatim.
    Restricted(String),
}

/// One exact source location in canonical repository coordinates.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct ProgramSourceLocation {
    line: u32,
    column: u32,
}

impl ProgramSourceLocation {
    /// Creates a stable one-based source location.
    #[must_use]
    pub const fn new(line: u32, column: u32) -> Self {
        Self { line, column }
    }

    /// Returns the one-based source line.
    #[must_use]
    pub const fn line(&self) -> u32 {
        self.line
    }

    /// Returns the one-based source column.
    #[must_use]
    pub const fn column(&self) -> u32 {
        self.column
    }
}

/// Language-neutral pattern used by observed control-flow structure.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProgramPattern {
    /// Pattern accepts every value.
    Wildcard,
    /// Pattern binds the matched value.
    Binding {
        /// Bound local identity.
        name: String,
    },
    /// Pattern selects one nominal or wrapper variant.
    Variant {
        /// Canonical source variant path.
        name: String,
        /// Nested payload patterns.
        fields: Vec<ProgramPattern>,
    },
    /// Ordered product pattern.
    Tuple {
        /// Nested component patterns.
        elements: Vec<ProgramPattern>,
    },
    /// Pattern semantics are not represented by the current PSM.
    Unsupported {
        /// Exact Rust pattern spelling.
        rust_spelling: String,
    },
}

/// Language-neutral expression structure required by later semantic consumers.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProgramExpression {
    /// Local binding reference.
    Binding {
        /// Binding identity.
        name: String,
    },
    /// Boolean literal.
    Boolean {
        /// Literal value.
        value: bool,
    },
    /// Integer literal retained without host-integer truncation.
    Integer {
        /// Canonical Rust literal spelling.
        value: String,
    },
    /// Unit value.
    Unit,
    /// Nominal variant or constant path.
    Variant {
        /// Canonical source path.
        name: String,
    },
    /// Ordered product expression.
    Tuple {
        /// Component expressions.
        elements: Vec<ProgramExpression>,
    },
    /// Direct field or tuple-field access with structured ownership.
    Field {
        /// Base value whose field is accessed.
        base: Box<ProgramExpression>,
        /// Named field or canonical tuple position.
        field: String,
    },
    /// Wrapper or nominal construction.
    Construction {
        /// Constructor path.
        constructor: String,
        /// Constructed payloads.
        arguments: Vec<ProgramExpression>,
    },
    /// Pattern-directed predicate such as Rust `if let`.
    PatternTest {
        /// Admission pattern.
        pattern: ProgramPattern,
        /// Value tested by the pattern.
        value: Box<ProgramExpression>,
    },
    /// Function or associated-function invocation.
    Call {
        /// Source reference used for PSM call-site correlation.
        reference: String,
        /// Ordered argument expressions.
        arguments: Vec<ProgramExpression>,
    },
    /// Receiver-style method invocation.
    MethodCall {
        /// Receiver expression.
        receiver: Box<ProgramExpression>,
        /// Method name.
        method: String,
        /// Ordered explicit arguments.
        arguments: Vec<ProgramExpression>,
    },
    /// Binary operation.
    Binary {
        /// Canonical operator spelling.
        operator: String,
        /// Left operand.
        left: Box<ProgramExpression>,
        /// Right operand.
        right: Box<ProgramExpression>,
    },
    /// Unary operation.
    Unary {
        /// Canonical operator spelling.
        operator: String,
        /// Operand.
        value: Box<ProgramExpression>,
    },
    /// Rust `?` propagation.
    Try {
        /// Propagated expression.
        value: Box<ProgramExpression>,
    },
    /// Shared or mutable reference construction.
    Reference {
        /// Whether mutation is permitted.
        mutable: bool,
        /// Referenced expression.
        value: Box<ProgramExpression>,
    },
    /// A recognized exceptional macro site.
    Exceptional {
        /// Stable exceptional operation identity.
        operation: String,
    },
    /// A structurally exact effect-bearing boundary without value interpretation.
    StructuralEffect {
        /// Stable structural operation identity.
        operation: String,
    },
    /// Expression semantics are not represented by the current PSM.
    Unsupported {
        /// Exact Rust expression spelling.
        rust_spelling: String,
    },
}

/// Structured assignable/readable program location.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProgramPlace {
    /// Local binding, including the canonical `self` receiver binding.
    Binding {
        /// Binding identity.
        name: String,
        /// Static type identity when established.
        static_type: Option<String>,
    },
    /// Direct named field of a supported place.
    Field {
        /// Structured base place.
        base: Box<ProgramPlace>,
        /// Resolved local nominal owner identity when known.
        nominal_owner: Option<String>,
        /// Source field identity.
        field: String,
        /// Static field type identity when established.
        static_type: Option<String>,
    },
    /// Direct positional field of a supported place.
    TupleField {
        /// Structured base place.
        base: Box<ProgramPlace>,
        /// Zero-based tuple field position.
        position: usize,
        /// Static field type identity when established.
        static_type: Option<String>,
    },
    /// Explicit dereference whose alias identity is not necessarily proven.
    Dereference {
        /// Referenced place.
        base: Box<ProgramPlace>,
        /// Static dereferenced type identity when established.
        static_type: Option<String>,
    },
    /// Place syntax outside the structured v3 boundary.
    Unsupported {
        /// Exact Rust spelling retained for coverage explanation.
        rust_spelling: String,
    },
}

impl ProgramPlace {
    /// Returns whether this place is rooted in the current receiver.
    #[must_use]
    pub fn is_receiver(&self) -> bool {
        match self {
            Self::Binding { name, .. } => name == "self",
            Self::Field { base, .. }
            | Self::TupleField { base, .. }
            | Self::Dereference { base, .. } => base.is_receiver(),
            Self::Unsupported { .. } => false,
        }
    }

    /// Returns the direct field identity when this is a field place.
    #[must_use]
    pub fn field_name(&self) -> Option<&str> {
        match self {
            Self::Field { field, .. } => Some(field),
            Self::TupleField { .. }
            | Self::Binding { .. }
            | Self::Dereference { .. }
            | Self::Unsupported { .. } => None,
        }
    }

    /// Returns the root binding identity when structurally available.
    #[must_use]
    pub fn root_binding(&self) -> Option<&str> {
        match self {
            Self::Binding { name, .. } => Some(name),
            Self::Field { base, .. }
            | Self::TupleField { base, .. }
            | Self::Dereference { base, .. } => base.root_binding(),
            Self::Unsupported { .. } => None,
        }
    }

    /// Returns the exact static type identity when attached to this place.
    #[must_use]
    pub fn static_type(&self) -> Option<&str> {
        match self {
            Self::Binding { static_type, .. }
            | Self::Field { static_type, .. }
            | Self::TupleField { static_type, .. }
            | Self::Dereference { static_type, .. } => static_type.as_deref(),
            Self::Unsupported { .. } => None,
        }
    }

    /// Returns the local nominal field-owner identity when resolved.
    #[must_use]
    pub fn nominal_owner(&self) -> Option<&str> {
        match self {
            Self::Field { nominal_owner, .. } => nominal_owner.as_deref(),
            _ => None,
        }
    }
}

/// Supported mutation category emitted without safety interpretation.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MutationKind {
    /// Direct assignment with `=`.
    Assignment,
    /// Compound assignment such as `+=`.
    CompoundAssignment,
    /// Direct update of a mutable named or tuple field.
    MutableFieldUpdate,
}

/// Confidence of one structured state-access or mutation fact.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PlaceResolutionState {
    /// Binding and field identity are structurally exact.
    ResolvedExact,
    /// The place is supported but its nominal/static type is incomplete.
    TypeUnknown,
    /// Alias or dereference semantics prevent exact identity.
    AliasUnknown,
    /// Place syntax is outside the implemented boundary.
    Unsupported,
}

/// One structured state read observed in an executable body.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct StateRead {
    id: String,
    symbol: String,
    place: ProgramPlace,
    resolution: PlaceResolutionState,
    provenance: ProgramProvenance,
}

impl StateRead {
    /// Returns the executable containing the read.
    #[must_use]
    pub fn symbol(&self) -> &str {
        &self.symbol
    }

    /// Returns the structured read place.
    #[must_use]
    pub const fn place(&self) -> &ProgramPlace {
        &self.place
    }

    /// Returns exact source provenance.
    #[must_use]
    pub const fn provenance(&self) -> &ProgramProvenance {
        &self.provenance
    }
}

/// One structured mutation observed in an executable body.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct ProgramMutation {
    id: String,
    symbol: String,
    target: ProgramPlace,
    mutation_kind: MutationKind,
    value: ProgramExpression,
    value_type: Option<String>,
    resolution: PlaceResolutionState,
    provenance: ProgramProvenance,
}

impl ProgramMutation {
    /// Returns the executable containing the mutation.
    #[must_use]
    pub fn symbol(&self) -> &str {
        &self.symbol
    }

    /// Returns the structured target place.
    #[must_use]
    pub const fn target(&self) -> &ProgramPlace {
        &self.target
    }

    /// Returns the assigned value expression.
    #[must_use]
    pub const fn value(&self) -> &ProgramExpression {
        &self.value
    }

    /// Returns the mutation category.
    #[must_use]
    pub const fn mutation_kind(&self) -> MutationKind {
        self.mutation_kind
    }

    /// Returns source provenance.
    #[must_use]
    pub const fn provenance(&self) -> &ProgramProvenance {
        &self.provenance
    }
}

/// One observed branch of a Rust match expression.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct ProgramMatchArm {
    pattern: ProgramPattern,
    guard: Option<ProgramExpression>,
    body: Vec<ProgramStatement>,
    provenance: ProgramProvenance,
}

impl ProgramMatchArm {
    /// Returns the arm admission pattern.
    #[must_use]
    pub const fn pattern(&self) -> &ProgramPattern {
        &self.pattern
    }

    /// Returns the optional guard expression.
    #[must_use]
    pub const fn guard(&self) -> Option<&ProgramExpression> {
        self.guard.as_ref()
    }

    /// Returns the arm statements.
    #[must_use]
    pub fn body(&self) -> &[ProgramStatement] {
        &self.body
    }

    /// Returns source provenance for the arm.
    #[must_use]
    pub const fn provenance(&self) -> &ProgramProvenance {
        &self.provenance
    }
}

/// A supported explicit transfer out of the current native control path.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, serde::Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AbruptControlMechanism {
    /// A compiler-resolved call of the predeclared Go panic object.
    GoBuiltinPanic,
    /// A Python raise statement with unresolved exception identity.
    PythonRaise,
}

impl AbruptControlMechanism {
    /// Returns the exact source mechanism retained in a control observation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GoBuiltinPanic => "go_builtin_panic",
            Self::PythonRaise => "python_raise",
        }
    }
}

/// Language-neutral statement/control structure emitted by the PSM analyzer.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProgramStatement {
    /// Local binding initialization.
    Let {
        /// Bound pattern.
        pattern: ProgramPattern,
        /// Initial value when present.
        value: Option<ProgramExpression>,
        /// Exact source provenance.
        provenance: ProgramProvenance,
    },
    /// Assignment to one supported place expression.
    Assign {
        /// Exact target spelling retained for the value-domain interpreter.
        target: String,
        /// Assigned value.
        value: ProgramExpression,
        /// Exact source provenance.
        provenance: ProgramProvenance,
    },
    /// Standalone expression.
    Expression {
        /// Expression structure.
        value: ProgramExpression,
        /// Exact source provenance.
        provenance: ProgramProvenance,
    },
    /// Function return contribution.
    Return {
        /// Returned expression; absent for unit return.
        value: Option<ProgramExpression>,
        /// Exact source provenance.
        provenance: ProgramProvenance,
    },
    /// Explicit abrupt exit from the current native body path.
    ///
    /// No caller recovery, process termination or named exception follows.
    AbruptExit {
        /// Independently admitted language-specific control mechanism.
        mechanism: AbruptControlMechanism,
        /// Exact source provenance.
        provenance: ProgramProvenance,
    },
    /// Conditional control-flow split.
    If {
        /// Branch predicate.
        condition: ProgramExpression,
        /// Statements evaluated when true.
        then_branch: Vec<ProgramStatement>,
        /// Statements evaluated when false.
        else_branch: Vec<ProgramStatement>,
        /// Exact source provenance.
        provenance: ProgramProvenance,
    },
    /// Pattern-directed control-flow split.
    Match {
        /// Matched value.
        value: ProgramExpression,
        /// Ordered source arms.
        arms: Vec<ProgramMatchArm>,
        /// Exact source provenance.
        provenance: ProgramProvenance,
    },
    /// Pattern-directed loop.
    WhileLet {
        /// Loop admission pattern.
        pattern: ProgramPattern,
        /// Re-evaluated source expression.
        value: ProgramExpression,
        /// Loop body.
        body: Vec<ProgramStatement>,
        /// Exact source provenance.
        provenance: ProgramProvenance,
    },
}

/// One executable body represented as observed control/value structure.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct ProgramBody {
    symbol: String,
    statements: Vec<ProgramStatement>,
    provenance: ProgramProvenance,
}

impl ProgramBody {
    /// Returns the owning executable symbol identity.
    #[must_use]
    pub fn symbol(&self) -> &str {
        &self.symbol
    }

    /// Returns canonical observed statements.
    #[must_use]
    pub fn statements(&self) -> &[ProgramStatement] {
        &self.statements
    }

    /// Returns the immutable source location and analyzer for this body.
    pub(crate) const fn provenance(&self) -> &ProgramProvenance {
        &self.provenance
    }
}

/// Exact source provenance for a PSM source fact.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct ProgramProvenance {
    path: String,
    location: ProgramSourceLocation,
    symbol_context: Option<String>,
    analyzer: String,
    analyzer_semantic_version: String,
}

impl ProgramProvenance {
    pub(crate) fn rust(
        path: impl Into<String>,
        location: ProgramSourceLocation,
        symbol_context: Option<String>,
    ) -> Self {
        Self {
            path: path.into(),
            location,
            symbol_context,
            analyzer: RUST_PROGRAM_ANALYZER_ID.into(),
            analyzer_semantic_version: RUST_PROGRAM_ANALYZER_VERSION.into(),
        }
    }

    /// Returns the canonical repository-relative source path.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Returns the stable source location.
    #[must_use]
    pub const fn location(&self) -> &ProgramSourceLocation {
        &self.location
    }
}

/// Language-neutral recursive static type representation.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SemanticType {
    /// Rust unit type.
    Unit,
    /// Rust never type.
    Never,
    /// Boolean value.
    Bool,
    /// Signed or unsigned integer family.
    Integer {
        /// Exact Rust integer family or explicit inferred-literal class.
        family: String,
    },
    /// Floating-point family.
    Float {
        /// Exact Rust floating family or explicit inferred-literal class.
        family: String,
    },
    /// Unicode scalar value.
    Char,
    /// Owned or borrowed string representation.
    String {
        /// Owned, borrowed, or language-defined string representation.
        representation: String,
    },
    /// Ordered product type.
    Tuple {
        /// Ordered element types.
        elements: Vec<SemanticType>,
    },
    /// Fixed-length homogeneous aggregate.
    Array {
        /// Homogeneous element type.
        element: Box<SemanticType>,
        /// Canonical Rust length expression.
        length: String,
    },
    /// Dynamically sized homogeneous view.
    Slice {
        /// Homogeneous element type.
        element: Box<SemanticType>,
    },
    /// Shared or mutable reference.
    Reference {
        /// Whether the reference permits mutation.
        mutable: bool,
        /// Declared lifetime when explicitly represented.
        lifetime: Option<String>,
        /// Referenced type.
        target: Box<SemanticType>,
    },
    /// Raw pointer.
    Pointer {
        /// Whether the raw pointer is mutable.
        mutable: bool,
        /// Pointed-to type.
        target: Box<SemanticType>,
    },
    /// Nominal language type.
    Named {
        /// Canonical nominal path spelling without generic arguments.
        name: String,
        /// Normalized generic type arguments.
        arguments: Vec<SemanticType>,
    },
    /// Function generic type parameter.
    GenericParameter {
        /// Declared generic parameter identity.
        name: String,
    },
    /// Optional value wrapper preserved semantically.
    Option {
        /// Wrapped value type.
        value: Box<SemanticType>,
    },
    /// Success/error wrapper preserved semantically.
    Result {
        /// Success value type.
        success: Box<SemanticType>,
        /// Error value type.
        error: Box<SemanticType>,
    },
    /// Statically declared function type.
    Function {
        /// Declared function input types.
        parameters: Vec<SemanticType>,
        /// Declared function result type.
        result: Box<SemanticType>,
    },
    /// Syntax whose exact static type semantics are outside v1.
    Unknown {
        /// Exact Rust spelling retained for unsupported type semantics.
        rust_spelling: String,
    },
}

/// Canonical deduplicated static type fact.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct ProgramType {
    id: String,
    language: String,
    semantic: SemanticType,
    rust_spellings: Vec<String>,
}

impl ProgramType {
    pub(crate) fn new(id: String, semantic: SemanticType, mut rust_spellings: Vec<String>) -> Self {
        rust_spellings.sort();
        rust_spellings.dedup();
        Self {
            id,
            language: "rust".into(),
            semantic,
            rust_spellings,
        }
    }

    /// Returns the deterministic type identity.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Returns the language-neutral type shape.
    #[must_use]
    pub const fn semantic(&self) -> &SemanticType {
        &self.semantic
    }
}

/// Kind of a locally governed nominal type declaration.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NominalTypeKind {
    /// A Rust record or tuple structure.
    Struct,
    /// A Rust sum type.
    Enum,
    /// A Rust trait declaration.
    Trait,
    /// A Rust type alias.
    TypeAlias,
}

/// One named or positional field owned by a nominal declaration.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct NominalField {
    name: String,
    position: usize,
    field_type: InterfaceType,
    provenance: ProgramProvenance,
}

impl NominalField {
    /// Returns the declared field identity.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the field's normalized static type.
    #[must_use]
    pub const fn field_type(&self) -> &InterfaceType {
        &self.field_type
    }
}

/// One enum variant and its supported payload fields.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct NominalVariant {
    name: String,
    fields: Vec<NominalField>,
    provenance: ProgramProvenance,
}

/// One source-authored local nominal type declaration.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct NominalType {
    id: String,
    qualified_name: String,
    language: String,
    package: String,
    crate_name: String,
    rust_module: String,
    fortress_module: String,
    kind: NominalTypeKind,
    generic_parameters: Vec<String>,
    fields: Vec<NominalField>,
    variants: Vec<NominalVariant>,
    trait_methods: Vec<String>,
    alias_target: Option<InterfaceType>,
    alias_transparent: bool,
    provenance: ProgramProvenance,
}

impl NominalType {
    /// Returns the stable derived nominal identity.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Returns the source-qualified nominal name.
    #[must_use]
    pub fn qualified_name(&self) -> &str {
        &self.qualified_name
    }

    /// Returns the declaration kind.
    #[must_use]
    pub const fn kind(&self) -> NominalTypeKind {
        self.kind
    }

    /// Returns the physical Fortress Module owner.
    #[must_use]
    pub fn fortress_module(&self) -> &str {
        &self.fortress_module
    }

    /// Returns direct nominal fields.
    #[must_use]
    pub fn fields(&self) -> &[NominalField] {
        &self.fields
    }

    /// Returns exact declaration provenance for this nominal type.
    #[must_use]
    pub const fn provenance(&self) -> &ProgramProvenance {
        &self.provenance
    }
}

/// Kind of a Rust implementation block.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProgramImplKind {
    /// Methods implemented directly for one type.
    Inherent,
    /// Methods implementing one trait for one type.
    Trait,
}

/// Resolution state of one implementation block's type identities.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ImplResolutionState {
    /// Self and optional trait identities resolve to local declarations.
    ResolvedLocal,
    /// At least one identity is external or generic.
    ExternalOrGeneric,
    /// Supported syntax could not establish one exact identity.
    Unresolved,
}

/// One source-authored Rust implementation block.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct ProgramImpl {
    id: String,
    package: String,
    crate_name: String,
    rust_module: String,
    fortress_module: String,
    kind: ProgramImplKind,
    self_type: InterfaceType,
    trait_type: Option<InterfaceType>,
    generic_parameters: Vec<String>,
    methods: Vec<String>,
    resolution: ImplResolutionState,
    provenance: ProgramProvenance,
}

/// One type use at an executable interface.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct InterfaceType {
    type_id: String,
    rust_spelling: String,
    resolution: TypeResolution,
}

impl InterfaceType {
    pub(crate) fn new(type_id: String, rust_spelling: String, resolution: TypeResolution) -> Self {
        Self {
            type_id,
            rust_spelling,
            resolution,
        }
    }

    /// Returns the referenced canonical type identity.
    #[must_use]
    pub fn type_id(&self) -> &str {
        &self.type_id
    }
}

/// Confidence of one normalized interface type.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TypeResolution {
    /// Type is exact from an explicit Rust signature.
    DeclaredExact,
    /// Type syntax is preserved but its semantic form is unsupported.
    Unsupported,
}

/// One executable parameter.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct ProgramParameter {
    position: usize,
    name: String,
    parameter_type: InterfaceType,
    provenance: ProgramProvenance,
}

impl ProgramParameter {
    pub(crate) fn new(
        position: usize,
        name: String,
        parameter_type: InterfaceType,
        provenance: ProgramProvenance,
    ) -> Self {
        Self {
            position,
            name,
            parameter_type,
            provenance,
        }
    }

    /// Returns the zero-based parameter position.
    #[must_use]
    pub const fn position(&self) -> usize {
        self.position
    }

    /// Returns the normalized parameter type reference.
    #[must_use]
    pub const fn parameter_type(&self) -> &InterfaceType {
        &self.parameter_type
    }

    /// Returns the source parameter identity.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns exact parameter declaration provenance.
    #[must_use]
    pub const fn provenance(&self) -> &ProgramProvenance {
        &self.provenance
    }
}

/// Optional Rust receiver semantics for one method.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct ProgramReceiver {
    mutable: bool,
    by_reference: bool,
    explicit_type: Option<InterfaceType>,
}

impl ProgramReceiver {
    pub(crate) const fn new(
        mutable: bool,
        by_reference: bool,
        explicit_type: Option<InterfaceType>,
    ) -> Self {
        Self {
            mutable,
            by_reference,
            explicit_type,
        }
    }

    /// Returns whether the receiver permits mutation.
    #[must_use]
    pub const fn is_mutable(&self) -> bool {
        self.mutable
    }

    /// Returns whether the receiver is borrowed.
    #[must_use]
    pub const fn is_by_reference(&self) -> bool {
        self.by_reference
    }
}

/// Rust declaration qualifiers retained independently from the neutral symbol kind.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct SymbolQualifiers {
    is_async: bool,
    is_unsafe: bool,
    is_const: bool,
}

impl SymbolQualifiers {
    pub(crate) const fn new(is_async: bool, is_unsafe: bool, is_const: bool) -> Self {
        Self {
            is_async,
            is_unsafe,
            is_const,
        }
    }

    /// Returns whether the declaration is unsafe.
    #[must_use]
    pub const fn is_unsafe(self) -> bool {
        self.is_unsafe
    }

    /// Returns whether invoking the declaration constructs an async future.
    #[must_use]
    pub const fn is_async(self) -> bool {
        self.is_async
    }
}

/// Whether an executable symbol is only declared or has an analyzable body.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SymbolBodyState {
    /// No executable body is present in the observed source.
    Declaration,
    /// The observed source contains an executable body.
    Definition,
}

/// Cargo and Rust namespace evidence carried by the v6 symbol projection.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
struct RustSymbolNamespace {
    crate_name: String,
    rust_module: String,
}

/// One deterministic executable symbol fact.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct ExecutableSymbol {
    id: String,
    identity_algorithm: String,
    identity_version: u16,
    legacy_ids: Vec<String>,
    qualified_name: String,
    language: String,
    package: String,
    #[serde(flatten)]
    rust_namespace: RustSymbolNamespace,
    fortress_module: String,
    classification: SymbolClassification,
    execution_provenance: ExecutionProvenance,
    source_path: String,
    kind: ExecutableSymbolKind,
    owner_type: Option<String>,
    owner_trait: Option<String>,
    parameters: Vec<ProgramParameter>,
    return_type: InterfaceType,
    receiver: Option<ProgramReceiver>,
    generic_parameters: Vec<String>,
    lifetimes: Vec<String>,
    qualifiers: SymbolQualifiers,
    visibility: SymbolVisibility,
    body_state: SymbolBodyState,
    provenance: ProgramProvenance,
}

impl ExecutableSymbol {
    /// Returns the deterministic semantic symbol identity.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Returns the canonical semantic identity algorithm.
    #[must_use]
    pub fn identity_algorithm(&self) -> &str {
        &self.identity_algorithm
    }

    /// Returns the canonical semantic identity algorithm version.
    #[must_use]
    pub const fn identity_version(&self) -> u16 {
        self.identity_version
    }

    /// Returns non-authoritative exact-snapshot legacy identity aliases.
    #[must_use]
    pub fn legacy_ids(&self) -> &[String] {
        &self.legacy_ids
    }

    /// Returns the human-readable Rust qualified name.
    #[must_use]
    pub fn qualified_name(&self) -> &str {
        &self.qualified_name
    }

    #[must_use]
    pub(crate) fn has_body(&self) -> bool {
        self.body_state == SymbolBodyState::Definition
    }

    /// Returns the physical Fortress Module owner.
    #[must_use]
    pub fn fortress_module(&self) -> &str {
        &self.fortress_module
    }

    /// Returns the canonical source file path.
    #[must_use]
    pub fn source_path(&self) -> &str {
        &self.source_path
    }

    /// Returns exact declaration provenance for this executable symbol.
    #[must_use]
    pub const fn provenance(&self) -> &ProgramProvenance {
        &self.provenance
    }

    /// Returns the production or Testing classification.
    #[must_use]
    pub const fn classification(&self) -> SymbolClassification {
        self.classification
    }

    /// Returns structurally established execution provenance.
    #[must_use]
    pub const fn execution_provenance(&self) -> ExecutionProvenance {
        self.execution_provenance
    }

    /// Returns the executable category.
    #[must_use]
    pub const fn kind(&self) -> ExecutableSymbolKind {
        self.kind
    }

    /// Returns the executable parameters.
    #[must_use]
    pub fn parameters(&self) -> &[ProgramParameter] {
        &self.parameters
    }

    /// Returns the normalized result type.
    #[must_use]
    pub const fn return_type(&self) -> &InterfaceType {
        &self.return_type
    }

    /// Returns optional receiver semantics.
    #[must_use]
    pub const fn receiver(&self) -> Option<&ProgramReceiver> {
        self.receiver.as_ref()
    }

    /// Returns the source owner type spelling for a method.
    #[must_use]
    pub fn owner_type(&self) -> Option<&str> {
        self.owner_type.as_deref()
    }

    /// Returns retained declaration qualifiers.
    #[must_use]
    pub const fn qualifiers(&self) -> SymbolQualifiers {
        self.qualifiers
    }

    /// Returns the observed language-neutral visibility.
    #[must_use]
    pub const fn visibility(&self) -> &SymbolVisibility {
        &self.visibility
    }
}

/// Authority by which an authored executable-symbol reference resolved.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SymbolReferenceAuthority {
    /// The authored reference already uses the current semantic identity.
    Current,
    /// The exact current snapshot maps a legacy token-stream identity uniquely.
    LegacyAlias,
}

/// One resolved current executable-symbol reference.
#[derive(Clone, Copy, Debug)]
pub struct ResolvedSymbolReference<'a> {
    symbol: &'a ExecutableSymbol,
    authority: SymbolReferenceAuthority,
}

impl<'a> ResolvedSymbolReference<'a> {
    /// Returns the current canonical executable symbol.
    #[must_use]
    pub const fn symbol(self) -> &'a ExecutableSymbol {
        self.symbol
    }

    /// Returns whether current identity or a legacy alias established resolution.
    #[must_use]
    pub const fn authority(self) -> SymbolReferenceAuthority {
        self.authority
    }
}

/// One exact authored legacy reference normalized to a current semantic identity.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct LegacySymbolReferenceUse {
    source_path: String,
    authored_reference: String,
    canonical_reference: String,
}

impl LegacySymbolReferenceUse {
    /// Records an unambiguous exact-snapshot legacy reference resolution.
    #[must_use]
    pub fn new(
        source_path: impl Into<String>,
        authored_reference: impl Into<String>,
        canonical_reference: impl Into<String>,
    ) -> Self {
        Self {
            source_path: source_path.into(),
            authored_reference: authored_reference.into(),
            canonical_reference: canonical_reference.into(),
        }
    }

    /// Returns the authored contract path carrying the legacy reference.
    #[must_use]
    pub fn source_path(&self) -> &str {
        &self.source_path
    }

    /// Returns the non-authoritative legacy identity found in source.
    #[must_use]
    pub fn authored_reference(&self) -> &str {
        &self.authored_reference
    }

    /// Returns the canonical current semantic identity.
    #[must_use]
    pub fn canonical_reference(&self) -> &str {
        &self.canonical_reference
    }
}

/// Prepared exact-snapshot lookup for current and legacy executable identities.
pub struct SymbolReferenceIndex<'a> {
    current: BTreeMap<&'a str, Vec<&'a ExecutableSymbol>>,
    legacy: BTreeMap<&'a str, Vec<&'a ExecutableSymbol>>,
    qualified: BTreeMap<&'a str, Vec<&'a ExecutableSymbol>>,
}

impl<'a> SymbolReferenceIndex<'a> {
    fn new(symbols: &'a [ExecutableSymbol]) -> Self {
        let mut current = BTreeMap::<_, Vec<_>>::new();
        let mut legacy = BTreeMap::<_, Vec<_>>::new();
        let mut qualified = BTreeMap::<_, Vec<_>>::new();
        for symbol in symbols {
            current.entry(symbol.id()).or_default().push(symbol);
            qualified
                .entry(symbol.qualified_name())
                .or_default()
                .push(symbol);
            for alias in symbol.legacy_ids() {
                legacy.entry(alias.as_str()).or_default().push(symbol);
            }
        }
        Self {
            current,
            legacy,
            qualified,
        }
    }

    /// Resolves a current identity or exact-snapshot legacy alias without guessing.
    ///
    /// # Errors
    ///
    /// Returns [`SymbolReferenceError`] when a current or legacy identity maps to
    /// more than one executable symbol.
    pub fn resolve(
        &self,
        reference: &str,
    ) -> Result<Option<ResolvedSymbolReference<'a>>, SymbolReferenceError> {
        if let Some(symbols) = self.current.get(reference) {
            return unique_reference(reference, symbols, SymbolReferenceAuthority::Current)
                .map(Some);
        }
        self.legacy
            .get(reference)
            .map(|symbols| {
                unique_reference(reference, symbols, SymbolReferenceAuthority::LegacyAlias)
            })
            .transpose()
    }

    /// Resolves exact canonical/legacy identities or an exact qualified name.
    /// Names do not establish permission, applicability or execution.
    ///
    /// # Errors
    /// Rejects ambiguous names rather than choosing the first candidate.
    pub fn resolve_readable(
        &self,
        reference: &str,
    ) -> Result<Option<ResolvedSymbolReference<'a>>, SymbolReferenceError> {
        if let Some(resolved) = self.resolve(reference)? {
            return Ok(Some(resolved));
        }
        self.qualified
            .get(reference)
            .map(|symbols| unique_reference(reference, symbols, SymbolReferenceAuthority::Current))
            .transpose()
    }
}

fn unique_reference<'a>(
    reference: &str,
    symbols: &[&'a ExecutableSymbol],
    authority: SymbolReferenceAuthority,
) -> Result<ResolvedSymbolReference<'a>, SymbolReferenceError> {
    if symbols.len() != 1 {
        return Err(SymbolReferenceError::Ambiguous {
            reference: reference.into(),
            candidates: symbols
                .iter()
                .map(|symbol| symbol.id().to_owned())
                .collect(),
        });
    }
    Ok(ResolvedSymbolReference {
        symbol: symbols[0],
        authority,
    })
}

/// Failure to normalize an authored executable-symbol reference safely.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SymbolReferenceError {
    /// More than one current symbol carries the same current or legacy identity.
    Ambiguous {
        /// Authored identity that could not be selected uniquely.
        reference: String,
        /// Sorted candidate current identities.
        candidates: Vec<String>,
    },
}

impl Display for SymbolReferenceError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ambiguous {
                reference,
                candidates,
            } => write!(
                formatter,
                "symbol reference `{reference}` is ambiguous among {}",
                candidates.join(", ")
            ),
        }
    }
}

impl Error for SymbolReferenceError {}

/// Resolution state assigned to every relevant call expression.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CallResolutionState {
    /// Exact governed callee resolved under supported static semantics.
    ResolvedStatic,
    /// Call target is outside the governed package ecosystem.
    External,
    /// Runtime dispatch prevents one exact target.
    DynamicDispatch,
    /// Supported syntax did not resolve confidently.
    Unresolved,
    /// Required semantics are outside the current PSM.
    Unsupported,
    /// Source or model violated a supported analyzer invariant.
    Invalid,
}

/// Accounted outcome for one syntactic operation occurrence.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum OperationOutcome {
    /// Supported exact local semantics were established.
    Resolved,
    /// The operation is owned outside the analyzed program.
    External,
    /// Runtime dispatch prevents one exact target.
    Dynamic,
    /// Supported syntax could not be resolved from available context.
    Unresolved,
    /// The frontend does not model this operation's full semantics.
    Unsupported,
}

/// One source-local operation, retained independently of grouped semantic calls.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct SyntacticOperation {
    occurrence_key: String,
    category: String,
    enclosing_symbol: String,
    reference: String,
    outcome: OperationOutcome,
    reason: Option<String>,
    semantic_operation_site_id: Option<String>,
    coverage_barrier: bool,
    provenance: ProgramProvenance,
}

impl SyntacticOperation {
    pub(crate) fn new(
        category: &str,
        enclosing_symbol: &str,
        reference: &str,
        outcome: OperationOutcome,
        reason: Option<String>,
        coverage_barrier: bool,
        provenance: ProgramProvenance,
    ) -> Self {
        let occurrence_key = canonical_fact_id(
            "occurrence",
            &(
                provenance.path(),
                provenance.location(),
                category,
                enclosing_symbol,
                reference,
            ),
        );
        Self {
            occurrence_key,
            category: category.into(),
            enclosing_symbol: enclosing_symbol.into(),
            reference: reference.into(),
            outcome,
            reason,
            semantic_operation_site_id: None,
            coverage_barrier,
            provenance,
        }
    }

    pub(crate) fn with_site(mut self, id: String) -> Self {
        self.semantic_operation_site_id = Some(id);
        self
    }

    /// Returns the syntax-local occurrence identity.
    #[must_use]
    pub fn occurrence_key(&self) -> &str {
        &self.occurrence_key
    }

    /// Returns the executable symbol containing this operation.
    #[must_use]
    pub fn enclosing_symbol(&self) -> &str {
        &self.enclosing_symbol
    }

    /// Returns the exact repository-relative source path.
    #[must_use]
    pub fn source_path(&self) -> &str {
        self.provenance.path()
    }

    /// Returns the frontend's reason for its accounted outcome.
    #[must_use]
    pub fn reason(&self) -> Option<&str> {
        self.reason.as_deref()
    }

    /// Returns the exact source spelling of the operation.
    #[must_use]
    pub fn reference(&self) -> &str {
        &self.reference
    }

    /// Returns the frontend's syntactic category.
    #[must_use]
    pub fn category(&self) -> &str {
        &self.category
    }

    /// Returns the linked semantic operation identity, when one was produced.
    #[must_use]
    pub fn semantic_operation_site_id(&self) -> Option<&str> {
        self.semantic_operation_site_id.as_deref()
    }

    /// Returns the single assigned outcome.
    #[must_use]
    pub const fn outcome(&self) -> OperationOutcome {
        self.outcome
    }

    /// Returns whether hidden source semantics block complete coverage.
    #[must_use]
    pub const fn coverage_barrier(&self) -> bool {
        self.coverage_barrier
    }
}

/// Stable semantic explanation for a non-static call classification.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CallResolutionReason {
    /// The receiver's exact static type was not established.
    UnknownReceiverType,
    /// More than one local method remained applicable.
    AmbiguousLocalMethod,
    /// The receiver remains a generic parameter.
    GenericReceiver,
    /// A trait-object call requires runtime dispatch.
    TraitObjectDispatch,
    /// Trait selection was not uniquely provable.
    UnresolvedTraitSelection,
    /// The receiver is known to be owned outside the governed workspace.
    ExternalReceiver,
    /// User-defined dereference semantics are outside v2.
    UnsupportedDeref,
    /// Executable semantics originate from a macro invocation.
    MacroGenerated,
    /// The target is a function-valued expression.
    FunctionPointer,
    /// The target is a closure without a stable executable identity.
    ClosureTarget,
    /// The syntax belongs to an unimplemented v2 semantic class.
    UnsupportedSyntax,
    /// A supported path did not resolve to a known target.
    UnknownPath,
    /// A local async body is constructed but execution is not established without polling.
    AsyncBodyNotPolled,
    /// Local type propagation reached its bounded fixed-point iteration limit.
    AnalyzerLimit,
}

/// Semantic authority used for a call classification.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolutionAuthority {
    /// Package/crate classification came from snapshot-bound Cargo manifest semantics.
    CargoManifest,
    /// Exact target followed a unique structural declaration path.
    StructuralExact,
    /// Exact target followed receiver-type and implementation-index semantics.
    TypeDirectedExact,
    /// Exact external ownership was established without analyzing its body.
    ExactExternalOwner,
    /// Runtime selection is represented by a sound candidate set.
    ConservativeCandidateSet,
    /// Supported syntax lacked sufficient static type information.
    InsufficientTypeInformation,
    /// A sound conservative class was established without one exact target.
    Conservative,
    /// No implemented semantic authority covers the construct.
    Unsupported,
}

/// One exact call-site observation.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct CallSiteEvidence {
    operation_site_id: String,
    reference: String,
    argument_count: usize,
    receiver: Option<ProgramPlace>,
    provenance: ProgramProvenance,
}

impl CallSiteEvidence {
    pub(crate) fn new(
        reference: String,
        argument_count: usize,
        provenance: ProgramProvenance,
    ) -> Self {
        Self {
            operation_site_id: String::new(),
            reference,
            argument_count,
            receiver: None,
            provenance,
        }
    }

    pub(crate) fn with_receiver(mut self, receiver: ProgramPlace) -> Self {
        self.receiver = Some(receiver);
        self
    }

    pub(crate) fn with_operation_site_id(mut self, operation_site_id: String) -> Self {
        self.operation_site_id = operation_site_id;
        self
    }
}

/// One normalized call relation or explicit unresolved call class.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct ProgramCall {
    id: String,
    caller: String,
    state: CallResolutionState,
    authority: ResolutionAuthority,
    reason: Option<CallResolutionReason>,
    callee: Option<String>,
    boundary_target_module: Option<String>,
    external_target: Option<String>,
    candidate_callees: Vec<String>,
    evidence: Vec<CallSiteEvidence>,
}

impl ProgramCall {
    /// Returns the deterministic semantic call-relationship identity.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Returns the caller identity.
    #[must_use]
    pub fn caller(&self) -> &str {
        &self.caller
    }

    /// Returns the exact callee when statically resolved.
    #[must_use]
    pub fn callee(&self) -> Option<&str> {
        self.callee.as_deref()
    }

    /// Returns the stable external package/item identity when established.
    #[must_use]
    pub fn external_target(&self) -> Option<&str> {
        self.external_target.as_deref()
    }

    /// Returns the call resolution state.
    #[must_use]
    pub const fn state(&self) -> CallResolutionState {
        self.state
    }

    /// Returns the stable residual-resolution reason, when applicable.
    #[must_use]
    pub const fn reason(&self) -> Option<CallResolutionReason> {
        self.reason
    }

    /// Returns supporting call sites.
    #[must_use]
    pub fn evidence(&self) -> &[CallSiteEvidence] {
        &self.evidence
    }
}

impl CallSiteEvidence {
    /// Returns the stable source-location-independent operation-site identity.
    #[must_use]
    pub fn operation_site_id(&self) -> &str {
        &self.operation_site_id
    }

    /// Returns the source reference spelling.
    #[must_use]
    pub fn reference(&self) -> &str {
        &self.reference
    }

    /// Returns exact call-site provenance.
    #[must_use]
    pub const fn provenance(&self) -> &ProgramProvenance {
        &self.provenance
    }

    /// Returns the structured receiver place for a method call.
    #[must_use]
    pub const fn receiver(&self) -> Option<&ProgramPlace> {
        self.receiver.as_ref()
    }
}

/// Initial value-transfer category supported by the current PSM.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ValueTransferKind {
    /// Function parameter enters its local binding.
    ParameterToBinding,
    /// Expression initializes or updates a local binding.
    ExpressionToBinding,
    /// Assignment moves a value to a place expression.
    Assignment,
    /// Expression contributes to the function result.
    ExpressionToReturn,
    /// Call argument corresponds to one callee parameter.
    ArgumentToParameter,
    /// Callee result enters a receiving binding or expression.
    ReturnToConsumer,
}

/// Resolution state for a bounded value-transfer fact.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TransferResolutionState {
    /// Transfer follows explicit supported syntax.
    SyntaxExact,
    /// Transfer is linked through one resolved static call.
    ResolvedStaticCall,
    /// Transfer exists but its exact static type is unknown.
    TypeUnknown,
    /// Required transfer semantics are outside the current PSM.
    Unsupported,
}

/// One value producer or consumer endpoint.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct ValueEndpoint {
    symbol: String,
    role: String,
    name: String,
    static_type: Option<String>,
}

impl ValueEndpoint {
    pub(crate) fn new(
        symbol: String,
        role: impl Into<String>,
        name: impl Into<String>,
        static_type: Option<String>,
    ) -> Self {
        Self {
            symbol,
            role: role.into(),
            name: name.into(),
            static_type,
        }
    }

    /// Returns the endpoint's executable symbol.
    #[must_use]
    pub fn symbol(&self) -> &str {
        &self.symbol
    }

    /// Returns the endpoint semantic role.
    #[must_use]
    pub fn role(&self) -> &str {
        &self.role
    }

    /// Returns the endpoint-local identity or source expression.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the PSM static type identity when known.
    #[must_use]
    pub fn static_type(&self) -> Option<&str> {
        self.static_type.as_deref()
    }
}

/// One bounded source-level value transfer.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct ValueTransfer {
    id: String,
    kind: ValueTransferKind,
    producer: ValueEndpoint,
    consumer: ValueEndpoint,
    resolution: TransferResolutionState,
    provenance: ProgramProvenance,
}

impl ValueTransfer {
    /// Returns the transfer category.
    #[must_use]
    pub const fn kind(&self) -> ValueTransferKind {
        self.kind
    }

    /// Returns the producing endpoint.
    #[must_use]
    pub const fn producer(&self) -> &ValueEndpoint {
        &self.producer
    }

    /// Returns the consuming endpoint.
    #[must_use]
    pub const fn consumer(&self) -> &ValueEndpoint {
        &self.consumer
    }

    /// Returns exact transfer provenance.
    #[must_use]
    pub const fn provenance(&self) -> &ProgramProvenance {
        &self.provenance
    }
}

/// Explicit type/value transformation category retained for later domain analysis.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TransformationKind {
    /// Nominal or aggregate value construction.
    Construction,
    /// Pattern destructuring.
    Destructuring,
    /// Rust `as` cast.
    Cast,
    /// Explicit conversion call such as `into` or `from`.
    ConversionCall,
    /// Optional-value construction or extraction.
    OptionTransition,
    /// Result construction or propagation.
    ResultTransition,
    /// Pattern-mediated narrowing.
    PatternNarrowing,
    /// Reference or mutability transition.
    ReferenceTransition,
}

/// One explicit source transformation fact.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct TypeTransformation {
    id: String,
    symbol: String,
    kind: TransformationKind,
    source_type: Option<String>,
    target_type: Option<String>,
    provenance: ProgramProvenance,
}

/// One resolved call that crosses physical Fortress Module territory.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct CrossModuleCall {
    caller: String,
    callee: String,
    source_module: String,
    target_module: String,
    callee_module: String,
    call: String,
    evidence: Vec<CallSiteEvidence>,
}

/// One call strongly connected component.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct CallComponent {
    id: String,
    symbols: Vec<String>,
    recursive: bool,
}

/// Deterministic call graph derivations over resolved static calls only.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CallTopology {
    direct_callees: BTreeMap<String, Vec<String>>,
    direct_callers: BTreeMap<String, Vec<String>>,
    transitive_reachability: BTreeMap<String, Vec<String>>,
    strongly_connected_components: Vec<CallComponent>,
    recursive_symbols: Vec<String>,
    entry_candidates: Vec<String>,
    leaf_symbols: Vec<String>,
    cross_package_calls: Vec<String>,
}

impl CallTopology {
    /// Returns recursive call components, including direct recursion.
    #[must_use]
    pub fn strongly_connected_components(&self) -> &[CallComponent] {
        &self.strongly_connected_components
    }
}

impl CallComponent {
    /// Returns the canonical component identity.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Returns the canonical executable identities within the component.
    #[must_use]
    pub fn symbols(&self) -> &[String] {
        &self.symbols
    }

    /// Returns whether this component represents direct or mutual recursion.
    #[must_use]
    pub const fn is_recursive(&self) -> bool {
        self.recursive
    }
}

/// Analyzer agreement between PSM call projection and Implementation Observation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AnalyzerCoherency {
    status: String,
    checked_cross_module_calls: usize,
    missing_observation_edges: Vec<String>,
}

impl AnalyzerCoherency {
    /// Returns whether all resolved cross-Module calls have observation support.
    #[must_use]
    pub fn is_coherent(&self) -> bool {
        self.status == "coherent"
    }
}

/// Aggregate exact coverage counts for one PSM document.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct ProgramCoverage {
    source_files: usize,
    observed_source_files: usize,
    opened_source_files: usize,
    parsed_source_files: usize,
    symbol_bearing_source_files: usize,
    packages: usize,
    executable_symbols: usize,
    nominal_types: usize,
    nominal_structs: usize,
    nominal_enums: usize,
    nominal_traits: usize,
    nominal_type_aliases: usize,
    nominal_fields: usize,
    nominal_variants: usize,
    impls: usize,
    production_symbols: usize,
    testing_symbols: usize,
    production_capable_symbols: usize,
    test_only_symbols: usize,
    unknown_provenance_symbols: usize,
    free_functions: usize,
    associated_functions: usize,
    inherent_methods: usize,
    trait_method_declarations: usize,
    trait_method_implementations: usize,
    resolved_static_calls: usize,
    external_calls: usize,
    dynamic_dispatch_calls: usize,
    unresolved_calls: usize,
    unsupported_calls: usize,
    invalid_calls: usize,
    cross_module_calls: usize,
    cross_package_calls: usize,
    recursive_components: usize,
    value_transfers: usize,
    transformations: usize,
    state_reads: usize,
    mutations: usize,
    resolved_mutations: usize,
    uncertain_mutations: usize,
}

/// Aggregate call-resolution states and stable residual reasons.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ResolutionSummary {
    resolved_static: usize,
    external: usize,
    dynamic_dispatch: usize,
    unresolved: usize,
    unsupported: usize,
    invalid: usize,
    reasons: BTreeMap<String, usize>,
    fixed_point_iterations: usize,
}

impl ProgramCoverage {
    /// Returns all observed Rust source files, including unparsed ones.
    #[must_use]
    pub const fn observed_source_files(self) -> usize {
        self.observed_source_files
    }

    /// Returns Rust source files whose snapshot-bound bytes were opened and verified.
    #[must_use]
    pub const fn opened_source_files(self) -> usize {
        self.opened_source_files
    }

    /// Returns Rust source files successfully parsed in at least one Cargo target.
    #[must_use]
    pub const fn parsed_source_files(self) -> usize {
        self.parsed_source_files
    }

    /// Returns parsed files containing at least one executable symbol.
    #[must_use]
    pub const fn symbol_bearing_source_files(self) -> usize {
        self.symbol_bearing_source_files
    }
    /// Returns the number of executable symbols.
    #[must_use]
    pub const fn executable_symbols(self) -> usize {
        self.executable_symbols
    }

    /// Returns executable symbols that are not structurally restricted to tests.
    #[must_use]
    pub const fn production_capable_symbols(self) -> usize {
        self.production_capable_symbols
    }

    /// Returns executable symbols proven confined to test compilation.
    #[must_use]
    pub const fn test_only_symbols(self) -> usize {
        self.test_only_symbols
    }

    /// Returns executable symbols whose execution provenance is unresolved.
    #[must_use]
    pub const fn unknown_provenance_symbols(self) -> usize {
        self.unknown_provenance_symbols
    }

    /// Returns the number of invalid calls.
    #[must_use]
    pub const fn invalid_calls(self) -> usize {
        self.invalid_calls
    }

    /// Returns the resolved static call count.
    #[must_use]
    pub const fn resolved_static_calls(self) -> usize {
        self.resolved_static_calls
    }
}

/// Distinct observation and semantic coverage for one source file.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct FileCoverageRecord {
    path: String,
    observed: bool,
    opened: bool,
    parsed: bool,
    symbol_bearing: bool,
    limitation: Option<String>,
}

impl FileCoverageRecord {
    pub(crate) fn new(path: String, parsed: bool, symbol_bearing: bool) -> Self {
        Self {
            path,
            observed: true,
            opened: true,
            parsed,
            symbol_bearing,
            limitation: (!parsed).then(|| "not_in_resolved_cargo_target".into()),
        }
    }

    /// Returns the canonical source path.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Returns whether this file was parsed in a target.
    #[must_use]
    pub const fn parsed(&self) -> bool {
        self.parsed
    }
}

/// One exact semantic source input participating in PSM identity.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct ProgramSourceInput {
    path: String,
    role: ProgramInputRole,
    sha256: String,
}

impl ProgramSourceInput {
    /// Returns the exact repository path.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Returns the semantic input role.
    #[must_use]
    pub const fn role(&self) -> ProgramInputRole {
        self.role
    }

    /// Returns the role-specific content identity.
    #[must_use]
    pub fn sha256(&self) -> &str {
        &self.sha256
    }
}

/// Classifies one source input through registered authority schema identity and Cargo conventions.
#[must_use]
pub fn program_input_descriptor(path: &str, bytes: &[u8]) -> Option<ProgramSourceInput> {
    rust::semantic_input_descriptor(path, bytes)
}

/// Typed reason one input can change Program Semantics.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProgramInputRole {
    /// Rust source bytes.
    RustSource,
    /// Cargo package or workspace declaration.
    CargoManifest,
    /// Exact Cargo dependency resolution.
    CargoLock,
    /// Project identity and source ownership selection.
    ProjectIdentity,
    /// Module stable identity without policy body.
    ModuleIdentity,
    /// A candidate authority path whose schema role cannot be established.
    Unknown,
}

/// Canonical PSM provenance envelope.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ProgramModelProvenance {
    identity_kind: String,
    semantic_inputs: Vec<ProgramSourceInput>,
    ownership_authority: String,
    testing_authority: String,
}

/// Canonical Program Semantic Model v6 document.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ProgramSemanticModel {
    #[serde(skip)]
    digest_memo: crate::program_semantics::ModelDigestMemo,
    #[serde(rename = "$schema")]
    schema: String,
    schema_version: u16,
    semantic_version: String,
    project_id: Option<String>,
    source_identity: String,
    program_context: ProgramContext,
    analyzers: Vec<AnalyzerDescriptor>,
    languages: Vec<String>,
    packages: Vec<ProgramPackage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    native_graphs: Option<Vec<native_graph::NativeLanguageGraph>>,
    nominal_types: Vec<NominalType>,
    impls: Vec<ProgramImpl>,
    symbols: Vec<ExecutableSymbol>,
    types: Vec<ProgramType>,
    calls: Vec<ProgramCall>,
    operation_inventory: Vec<SyntacticOperation>,
    file_coverage: Vec<FileCoverageRecord>,
    bodies: Vec<ProgramBody>,
    value_transfers: Vec<ValueTransfer>,
    transformations: Vec<TypeTransformation>,
    state_reads: Vec<StateRead>,
    mutations: Vec<ProgramMutation>,
    module_boundaries: Vec<CrossModuleCall>,
    call_topology: CallTopology,
    resolution_summary: ResolutionSummary,
    coverage: ProgramCoverage,
    analyzer_coherency: AnalyzerCoherency,
    unsupported_semantics: Vec<String>,
    provenance: ProgramModelProvenance,
}

impl ProgramSemanticModel {
    /// Returns the governed project identity.
    #[must_use]
    pub fn project_id(&self) -> Option<&str> {
        self.project_id.as_deref()
    }

    /// Returns the exact semantic input identity.
    #[must_use]
    pub fn source_identity(&self) -> &str {
        &self.source_identity
    }

    /// Returns the exact immutable input descriptors in canonical provenance order.
    #[must_use]
    pub fn semantic_inputs(&self) -> &[ProgramSourceInput] {
        &self.provenance.semantic_inputs
    }

    /// Returns the exact frontend, package and configuration context.
    #[must_use]
    pub const fn program_context(&self) -> &ProgramContext {
        &self.program_context
    }

    /// Returns additional qualified native executable graphs, when selected.
    #[must_use]
    pub fn native_graphs(&self) -> Option<&[native_graph::NativeLanguageGraph]> {
        self.native_graphs.as_deref()
    }

    /// Symbol identity, governing Module and physical source across admitted frontends.
    pub(crate) fn executable_origins(&self) -> impl Iterator<Item = (&str, &str, &str)> {
        self.symbols
            .iter()
            .map(|symbol| (symbol.id(), symbol.fortress_module(), symbol.source_path()))
            .chain(
                self.native_graphs()
                    .into_iter()
                    .flatten()
                    .flat_map(|graph| graph.symbols.iter())
                    .map(|symbol| {
                        (
                            symbol.id.as_str(),
                            symbol.fortress_module.as_str(),
                            symbol.declaration.path.as_str(),
                        )
                    }),
            )
    }

    /// Attaches a verified Go workspace graph to this exact-snapshot model.
    ///
    /// The v6 Rust projection remains intact. A selected v5 receipt uses the
    /// v7 graph envelope; a receiver-qualified v6 receipt uses v8, and a
    /// complete selected v7 workspace receipt uses v9.
    ///
    /// # Errors
    /// Refuses unsupported receipts, missing ownership or dependencies, and
    /// conflicting replacements. Replaying the same graph is idempotent.
    pub fn with_go_workspace_graph(
        self,
        receipt: &self::go_observation::GoNativeWorkspaceObservation,
        ownerships: &[crate::implementation_observation::SourceOwnership],
        observed_module_dependencies: &BTreeSet<(String, String)>,
    ) -> Result<Self, ProgramSemanticError> {
        self.with_go_workspace_graph_and_tests(
            receipt,
            &[],
            ownerships,
            observed_module_dependencies,
        )
    }

    pub(crate) fn with_go_workspace_graph_and_tests(
        mut self,
        receipt: &self::go_observation::GoNativeWorkspaceObservation,
        tests: &[self::go_observation::GoSelectedTestInventory],
        ownerships: &[crate::implementation_observation::SourceOwnership],
        observed_module_dependencies: &BTreeSet<(String, String)>,
    ) -> Result<Self, ProgramSemanticError> {
        let graph = receipt
            .native_program_graph(ownerships, tests)
            .map_err(|error| ProgramSemanticError::NativeGraph(error.to_string()))?;
        let modules = graph
            .symbols
            .iter()
            .map(|symbol| (symbol.id.as_str(), symbol.fortress_module.as_str()))
            .collect::<BTreeMap<_, _>>();
        let mut checked = 0usize;
        let mut missing = Vec::new();
        for call in &graph.calls {
            let Some(callee) = &call.callee else { continue };
            let (Some(caller_module), Some(target_module)) = (
                modules.get(call.caller.as_str()),
                modules.get(callee.as_str()),
            ) else {
                return Err(ProgramSemanticError::NativeGraph(
                    "Go graph contains a call outside its symbol inventory".into(),
                ));
            };
            if caller_module != target_module {
                checked += 1;
                if !observed_module_dependencies
                    .contains(&(caller_module.to_string(), target_module.to_string()))
                {
                    missing.push(format!(
                        "{caller_module} -> {target_module} via {}",
                        call.id
                    ));
                }
            }
        }
        if !missing.is_empty() {
            return Err(ProgramSemanticError::AnalyzerDisagreement(missing));
        }
        // Recheck dependencies even on replay. Changing a bound contribution
        // requires rebuilding the model from the corresponding snapshot.
        if let Some(existing) = self.native_graphs.as_deref()
            && let Some(bound) = existing.iter().find(|item| item.language == graph.language)
        {
            return if bound == &graph {
                Ok(self)
            } else {
                Err(ProgramSemanticError::NativeGraph(
                    "conflicting Go contribution to an already bound model".into(),
                ))
            };
        }
        self.analyzer_coherency.checked_cross_module_calls += checked;
        let (schema, schema_version, semantic_version, analyzer) =
            receipt.model_identity(&graph)?;
        self.schema = schema.into();
        self.schema_version = schema_version;
        self.semantic_version = semantic_version.into();
        self.languages.push("go".into());
        self.languages.sort();
        self.languages.dedup();
        self.analyzers.push(analyzer);
        self.analyzers.sort();
        let graphs = self.native_graphs.get_or_insert_with(Vec::new);
        graphs.push(graph);
        graphs.sort_by(|a, b| a.language.cmp(&b.language));
        self.digest_memo = ModelDigestMemo::default();
        Ok(self)
    }

    /// Returns all executable symbols in canonical order.
    #[must_use]
    pub fn symbols(&self) -> &[ExecutableSymbol] {
        &self.symbols
    }

    /// Builds one canonical lookup for current identities and legacy aliases.
    #[must_use]
    pub fn symbol_reference_index(&self) -> SymbolReferenceIndex<'_> {
        SymbolReferenceIndex::new(&self.symbols)
    }

    /// Returns locally governed nominal declarations.
    #[must_use]
    pub fn nominal_types(&self) -> &[NominalType] {
        &self.nominal_types
    }

    /// Returns source implementation blocks.
    #[must_use]
    pub fn impls(&self) -> &[ProgramImpl] {
        &self.impls
    }

    /// Returns all normalized calls and explicit coverage states.
    #[must_use]
    pub fn calls(&self) -> &[ProgramCall] {
        &self.calls
    }

    /// Returns every enumerated syntactic operation with one outcome.
    #[must_use]
    pub fn operation_inventory(&self) -> &[SyntacticOperation] {
        &self.operation_inventory
    }

    /// Returns per-file observation and parse coverage.
    #[must_use]
    pub fn file_coverage(&self) -> &[FileCoverageRecord] {
        &self.file_coverage
    }

    /// Returns observed executable body structure.
    #[must_use]
    pub fn bodies(&self) -> &[ProgramBody] {
        &self.bodies
    }

    /// Returns normalized static types.
    #[must_use]
    pub fn types(&self) -> &[ProgramType] {
        &self.types
    }

    /// Returns bounded value-transfer facts.
    #[must_use]
    pub fn value_transfers(&self) -> &[ValueTransfer] {
        &self.value_transfers
    }

    /// Returns structured field/state reads.
    #[must_use]
    pub fn state_reads(&self) -> &[StateRead] {
        &self.state_reads
    }

    /// Returns structured mutations.
    #[must_use]
    pub fn mutations(&self) -> &[ProgramMutation] {
        &self.mutations
    }

    /// Returns cross-Module static calls.
    #[must_use]
    pub fn module_boundaries(&self) -> &[CrossModuleCall] {
        &self.module_boundaries
    }

    /// Returns deterministic call-graph derivations.
    #[must_use]
    pub const fn call_topology(&self) -> &CallTopology {
        &self.call_topology
    }

    /// Returns aggregate coverage counts.
    #[must_use]
    pub const fn coverage(&self) -> ProgramCoverage {
        self.coverage
    }

    /// Returns analyzer-projection coherency.
    #[must_use]
    pub const fn analyzer_coherency(&self) -> &AnalyzerCoherency {
        &self.analyzer_coherency
    }

    /// Returns explicit unsupported semantic classes.
    #[must_use]
    pub fn unsupported_semantics(&self) -> &[String] {
        &self.unsupported_semantics
    }

    /// Serializes canonical UTF-8 JSON with two-space indentation and one LF.
    ///
    /// # Errors
    ///
    /// Returns an error when the in-memory model cannot be serialized.
    pub fn to_canonical_json(&self) -> Result<String, serde_json::Error> {
        let mut document = serde_json::to_string_pretty(self)?;
        document.push('\n');
        Ok(document)
    }

    /// Keep the authored program context stable. A composed evaluation also
    /// binds each analyzer, receipt, target and native semantic contribution.
    pub(crate) fn evaluation_context_digest(&self) -> Result<String, serde_json::Error> {
        if self
            .native_graphs()
            .is_some_and(|graphs| !graphs.is_empty())
        {
            self.digest()
        } else {
            Ok(self.program_context().digest())
        }
    }

    /// Computes SHA-256 over canonical serialized bytes.
    ///
    /// # Errors
    ///
    /// Returns an error when canonical serialization fails.
    pub fn digest(&self) -> Result<String, serde_json::Error> {
        self.digest_memo.digest(self)
    }
}

/// Facts and attribution supplied together by the in-process producer.
struct ProgramProducerFacts {
    selected_root: Option<String>,
    analyzer: AnalyzerDescriptor,
    unsupported_semantics: &'static [&'static str],
    source_identity: String,
    program_context: ProgramContext,
    source_inputs: Vec<ProgramSourceInput>,
    source_files: usize,
    packages: Vec<ProgramPackage>,
    nominal_types: Vec<NominalType>,
    impls: Vec<ProgramImpl>,
    symbols: Vec<ExecutableSymbol>,
    types: Vec<ProgramType>,
    calls: Vec<ProgramCall>,
    operation_inventory: Vec<SyntacticOperation>,
    file_coverage: Vec<FileCoverageRecord>,
    bodies: Vec<ProgramBody>,
    value_transfers: Vec<ValueTransfer>,
    transformations: Vec<TypeTransformation>,
    state_reads: Vec<StateRead>,
    mutations: Vec<ProgramMutation>,
    fixed_point_iterations: usize,
}

/// Actual producer work performed during one program preparation.
///
/// These counters are operational observations and never enter model identities.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ProgramSemanticWork {
    /// Source files structurally parsed during this preparation.
    pub parsed_files: usize,
    /// Source-file parse units retained without reparsing.
    pub reused_parse_files: usize,
    /// Source-file declaration units rebuilt from current parse inputs.
    pub rebuilt_declaration_files: usize,
    /// Source-file declaration units retained without recollection.
    pub reused_declaration_files: usize,
    /// Executable body units analyzed from current inputs.
    pub analyzed_bodies: usize,
    /// Executable body units retained without body analysis.
    pub reused_bodies: usize,
    /// Callers whose call facts were rebuilt from current body inputs.
    pub rebuilt_callers: usize,
    /// Callers whose complete call facts were retained.
    pub reused_callers: usize,
    /// Weak connected graph units whose SCCs and reachability were recomputed.
    pub recomputed_components: usize,
    /// Weak connected graph units retained with unchanged complete graph inputs.
    pub reused_components: usize,
    /// Actual type-resolution rounds executed, excluding retained results.
    pub type_fixed_point_rounds: usize,
}

impl ProgramSemanticWork {
    /// Returns the source-file parse work count.
    #[must_use]
    pub const fn parsed_files(&self) -> usize {
        self.parsed_files
    }

    /// Returns the number of retained source parse units.
    #[must_use]
    pub const fn reused_parse_files(&self) -> usize {
        self.reused_parse_files
    }

    /// Returns the source-file declaration rebuilding count.
    #[must_use]
    pub const fn rebuilt_declaration_files(&self) -> usize {
        self.rebuilt_declaration_files
    }

    /// Returns the number of retained declaration units.
    #[must_use]
    pub const fn reused_declaration_files(&self) -> usize {
        self.reused_declaration_files
    }

    /// Returns the number of bodies actually analyzed.
    #[must_use]
    pub const fn analyzed_bodies(&self) -> usize {
        self.analyzed_bodies
    }

    /// Returns the number of body units retained without analysis.
    #[must_use]
    pub const fn reused_bodies(&self) -> usize {
        self.reused_bodies
    }

    /// Returns the number of caller units actually rebuilt.
    #[must_use]
    pub const fn rebuilt_callers(&self) -> usize {
        self.rebuilt_callers
    }

    /// Returns the number of retained caller units.
    #[must_use]
    pub const fn reused_callers(&self) -> usize {
        self.reused_callers
    }

    /// Returns the number of graph units recomputed from current edges.
    #[must_use]
    pub const fn recomputed_components(&self) -> usize {
        self.recomputed_components
    }

    /// Returns the number of complete graph units retained.
    #[must_use]
    pub const fn reused_components(&self) -> usize {
        self.reused_components
    }

    /// Returns actual type-resolution rounds executed during this preparation.
    #[must_use]
    pub const fn type_fixed_point_rounds(&self) -> usize {
        self.type_fixed_point_rounds
    }
}

/// Why reusable facts could not establish complete unchanged dependencies.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProgramPreparationFallback {
    /// Frontend, package, target, generated inputs or selected context changed.
    ContextChanged,
    /// Physical or logical source ownership or testing authority changed.
    OwnershipChanged,
    /// The set of observed semantic source files changed.
    SourceSetChanged,
    /// A declaration, interface, implementation or destructor binding changed.
    DeclarationChanged,
    /// An import or lexical lookup scope changed.
    ImportScopeChanged,
    /// Complete dependency equivalence is outside the supported reuse proof.
    UnsupportedDependency,
}

impl ProgramPreparationFallback {
    /// Returns the operational full-evaluation state, independent of semantic facts.
    #[must_use]
    pub const fn status(&self) -> &'static str {
        "FULL_REEVALUATION_REQUIRED"
    }

    /// Returns the stable operational reason for requiring full evaluation.
    #[must_use]
    pub const fn reason(&self) -> &'static str {
        match self {
            Self::ContextChanged => "context_changed",
            Self::OwnershipChanged => "ownership_changed",
            Self::SourceSetChanged => "source_set_changed",
            Self::DeclarationChanged => "declaration_changed",
            Self::ImportScopeChanged => "import_scope_changed",
            Self::UnsupportedDependency => "unsupported_dependency",
        }
    }
}

/// Neutral dependency query authority owned by Program Semantics.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ProgramDependencyKind {
    /// Exact source bytes required by a producer unit.
    Source,
    /// Frontend, Cargo and selected configuration context.
    Context,
    /// Governing physical or logical ownership and testing classification.
    Ownership,
    /// A successful or unsuccessful executable/name lookup.
    Name,
    /// A type or method-selection lookup.
    Type,
    /// Lexical aliases, imports and source namespace visibility.
    ImportScope,
    /// Conditional compilation and execution provenance.
    Cfg,
    /// Destructor or other implicit executable effect dependency.
    Effect,
}

/// Result of one dependency query, including unsuccessful resolution.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ProgramDependencyResult {
    /// Canonical exact identities observed by the lookup.
    Resolved(Vec<String>),
    /// The lookup found no sufficiently exact current binding.
    Unresolved,
    /// The frontend cannot completely enumerate this query's semantics.
    Unsupported,
}

/// One complete neutral dependency read, with misses preserved.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ProgramDependencyRead {
    /// Repository-relative source unit containing the query.
    pub source_path: String,
    /// Canonical caller identity when the query belongs to an executable body.
    pub caller: Option<String>,
    /// Authority class for the dependency query.
    pub kind: ProgramDependencyKind,
    /// Exact query key, including its source scope where required.
    pub query: String,
    /// Observed exact result, unresolved lookup or unsupported semantics.
    pub result: ProgramDependencyResult,
}

impl ProgramDependencyRead {
    /// Returns the repository-relative source unit containing this query.
    #[must_use]
    pub fn source_path(&self) -> &str {
        &self.source_path
    }

    /// Returns the executable caller, when applicable.
    #[must_use]
    pub fn caller(&self) -> Option<&str> {
        self.caller.as_deref()
    }

    /// Returns this query's neutral authority class.
    #[must_use]
    pub const fn kind(&self) -> ProgramDependencyKind {
        self.kind
    }

    /// Returns the complete lookup key.
    #[must_use]
    pub fn query(&self) -> &str {
        &self.query
    }

    /// Returns the exact query outcome, preserving failed lookups.
    #[must_use]
    pub const fn result(&self) -> &ProgramDependencyResult {
        &self.result
    }
}

/// Coordinator-owned parse, declaration, body and graph preparation.
///
/// Syntax trees remain on the coordinator thread. Only the finished owned model
/// is shared with concurrent readers; this preparation never enters model JSON.
pub struct ProgramSemanticPreparation {
    rust: rust::PreparedRust,
    graph: graph::PreparedCallTopology,
    coordinator: PhantomData<Rc<()>>,
}

impl fmt::Debug for ProgramSemanticPreparation {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProgramSemanticPreparation")
            .field("retained_parse_files", &self.retained_parse_files())
            .field("retained_bodies", &self.retained_bodies())
            .field("retained_components", &self.retained_components())
            .field("fixed_point_iterations", &self.fixed_point_iterations())
            .finish_non_exhaustive()
    }
}

impl ProgramSemanticPreparation {
    /// Returns conservative operational allocation accounting for retained units.
    ///
    /// This charge is a bounded-storage input, not a measured RSS guarantee.
    #[must_use]
    pub fn accounted_resident_bytes(&self) -> usize {
        self.rust
            .accounted_resident_bytes()
            .saturating_add(self.graph.accounted_resident_bytes())
    }

    /// Returns the actual retained source parse-unit count.
    #[must_use]
    pub fn retained_parse_files(&self) -> usize {
        self.rust.retained_parse_files()
    }

    /// Returns the actual retained executable body-unit count.
    #[must_use]
    pub fn retained_bodies(&self) -> usize {
        self.rust.retained_bodies()
    }

    /// Returns the actual retained weak connected graph-unit count.
    #[must_use]
    pub fn retained_components(&self) -> usize {
        self.graph.retained_components()
    }

    /// Returns the retained model's bounded type-resolution iteration count.
    #[must_use]
    pub fn fixed_point_iterations(&self) -> usize {
        self.rust.fixed_point_iterations()
    }
}

/// Finished immutable model and coordinator preparation for the same exact input.
#[derive(Debug)]
pub struct PreparedProgramSemanticModel {
    /// Complete owned model suitable for immutable concurrent readers.
    pub model: ProgramSemanticModel,
    /// Coordinator-only reusable units for a subsequent exact input.
    pub preparation: ProgramSemanticPreparation,
    /// Actual work performed during this preparation.
    pub work: ProgramSemanticWork,
    /// Explicit conservative full reconstruction, when dependency reuse was unsafe.
    pub fallback: Option<ProgramPreparationFallback>,
    /// Complete sorted dependency reads, including unresolved queries.
    pub dependencies: Vec<ProgramDependencyRead>,
}

impl PreparedProgramSemanticModel {
    /// Returns the finished owned immutable model.
    #[must_use]
    pub const fn model(&self) -> &ProgramSemanticModel {
        &self.model
    }

    /// Returns coordinator-only reusable units for this exact input.
    #[must_use]
    pub const fn preparation(&self) -> &ProgramSemanticPreparation {
        &self.preparation
    }

    /// Returns actual work performed during preparation.
    #[must_use]
    pub const fn work(&self) -> &ProgramSemanticWork {
        &self.work
    }

    /// Returns the conservative full-reconstruction reason, when applicable.
    #[must_use]
    pub const fn fallback(&self) -> Option<ProgramPreparationFallback> {
        self.fallback
    }

    /// Returns complete sorted dependency reads, including query misses.
    #[must_use]
    pub fn dependencies(&self) -> &[ProgramDependencyRead] {
        &self.dependencies
    }
}

/// Prepares one canonical model from current inputs and optional reusable units.
///
/// Reuse never changes facts, output schema, identities or error precedence. A
/// missing complete dependency proof rebuilds from the unchanged cold inputs.
///
/// # Errors
///
/// Returns the same [`ProgramSemanticError`] as cold compilation of this input.
pub fn prepare_program_semantics(
    input: &ProgramSemanticInput,
    previous: Option<&ProgramSemanticPreparation>,
) -> Result<PreparedProgramSemanticModel, ProgramSemanticError> {
    let rust::PreparedRustResult {
        mut facts,
        preparation,
        mut work,
        fallback,
        mut dependencies,
    } = rust::analyze_prepared(input, previous.map(|value| &value.rust))?;
    sort_facts(&mut facts);
    let graph = graph::prepare_call_topology(
        &facts.symbols,
        &facts.calls,
        previous.map(|value| &value.graph),
    );
    work.recomputed_components = graph.recomputed_components;
    work.reused_components = graph.reused_components;
    for dependency in &mut dependencies {
        if let ProgramDependencyResult::Resolved(identities) = &mut dependency.result {
            identities.sort();
            identities.dedup();
        }
    }
    dependencies.sort();
    dependencies.dedup();
    let model = assemble_program_semantic_model(input, facts, graph.topology)?;
    Ok(PreparedProgramSemanticModel {
        model,
        preparation: ProgramSemanticPreparation {
            rust: preparation,
            graph: graph.preparation,
            coordinator: PhantomData,
        },
        work,
        fallback,
        dependencies,
    })
}

/// Compiles one deterministic Rust-backed Program Semantic Model.
///
/// # Errors
///
/// Returns [`ProgramSemanticError`] for snapshot mutation, malformed supported
/// input, missing physical ownership, or disagreement with Implementation
/// Observation over a resolved cross-Module call.
pub fn compile_program_semantic_model(
    input: &ProgramSemanticInput,
) -> Result<ProgramSemanticModel, ProgramSemanticError> {
    assemble_cold_model(input, rust::analyze_cold(input)?)
}

fn assemble_cold_model(
    input: &ProgramSemanticInput,
    mut facts: ProgramProducerFacts,
) -> Result<ProgramSemanticModel, ProgramSemanticError> {
    sort_facts(&mut facts);
    let topology = graph::compile_call_topology(&facts.symbols, &facts.calls);
    assemble_program_semantic_model(input, facts, topology)
}

fn sort_facts(facts: &mut ProgramProducerFacts) {
    facts.packages.sort();
    facts.nominal_types.sort();
    facts.impls.sort();
    facts.symbols.sort();
    facts.types.sort();
    facts.calls.sort();
    facts.operation_inventory.sort();
    facts.file_coverage.sort();
    facts.bodies.sort();
    facts.value_transfers.sort();
    facts.transformations.sort();
    facts.state_reads.sort();
    facts.mutations.sort();
}

#[allow(clippy::too_many_lines)]
fn assemble_program_semantic_model(
    input: &ProgramSemanticInput,
    facts: ProgramProducerFacts,
    topology: CallTopology,
) -> Result<ProgramSemanticModel, ProgramSemanticError> {
    let governed_owners = input
        .observation()
        .ownerships()
        .iter()
        .filter(|ownership| {
            ownership.authority()
                == crate::implementation_observation::SourceOwnershipAuthority::DeclaredModule
        })
        .map(crate::implementation_observation::SourceOwnership::owner)
        .collect::<BTreeSet<_>>();
    let module_boundaries = graph::derive_module_boundaries(&facts.symbols, &facts.calls)
        .into_iter()
        .filter(|boundary| {
            governed_owners.contains(boundary.source_module.as_str())
                && governed_owners.contains(boundary.target_module.as_str())
        })
        .collect::<Vec<_>>();
    let missing = module_boundaries
        .iter()
        .filter_map(|boundary| {
            let boundary_edge = (
                boundary.source_module.clone(),
                boundary.target_module.clone(),
            );
            let callee_edge = (
                boundary.source_module.clone(),
                boundary.callee_module.clone(),
            );
            (!input
                .observed_module_dependencies()
                .contains(&boundary_edge)
                && !input.observed_module_dependencies().contains(&callee_edge))
            .then_some(format!(
                "{} -> {} (callee {}) via {}",
                boundary_edge.0, boundary_edge.1, callee_edge.1, boundary.call
            ))
        })
        .collect::<Vec<_>>();
    if !missing.is_empty() {
        return Err(ProgramSemanticError::AnalyzerDisagreement(missing));
    }
    let analyzer_coherency = AnalyzerCoherency {
        status: "coherent".into(),
        checked_cross_module_calls: module_boundaries.len(),
        missing_observation_edges: Vec::new(),
    };
    let coverage = coverage(
        facts.source_files,
        &facts.file_coverage,
        &facts.packages,
        &facts.nominal_types,
        &facts.impls,
        &facts.symbols,
        &facts.calls,
        &facts.value_transfers,
        &facts.transformations,
        &facts.state_reads,
        &facts.mutations,
        &module_boundaries,
        &topology,
    );
    let resolution_summary = resolution_summary(&facts.calls, facts.fixed_point_iterations);
    let language = facts.analyzer.language.clone();
    Ok(ProgramSemanticModel {
        digest_memo: crate::program_semantics::ModelDigestMemo::default(),
        schema: PROGRAM_SEMANTIC_MODEL_SCHEMA.into(),
        schema_version: PROGRAM_SEMANTIC_MODEL_SCHEMA_VERSION,
        semantic_version: PROGRAM_SEMANTIC_MODEL_VERSION.into(),
        project_id: input.project_id().map(str::to_owned),
        source_identity: facts.source_identity,
        program_context: facts.program_context,
        analyzers: vec![facts.analyzer],
        languages: vec![language],
        packages: facts.packages,
        native_graphs: None,
        nominal_types: facts.nominal_types,
        impls: facts.impls,
        symbols: facts.symbols,
        types: facts.types,
        calls: facts.calls,
        operation_inventory: facts.operation_inventory,
        file_coverage: facts.file_coverage,
        bodies: facts.bodies,
        value_transfers: facts.value_transfers,
        transformations: facts.transformations,
        state_reads: facts.state_reads,
        mutations: facts.mutations,
        module_boundaries,
        call_topology: topology,
        resolution_summary,
        coverage,
        analyzer_coherency,
        unsupported_semantics: facts
            .unsupported_semantics
            .iter()
            .map(|value| (*value).into())
            .collect(),
        provenance: ProgramModelProvenance {
            identity_kind: "snapshot_bound_semantic_input_subset".into(),
            semantic_inputs: facts.source_inputs,
            ownership_authority: if input.observation().ownerships().iter().any(|ownership| {
                ownership.basis()
                    == crate::implementation_observation::SourceOwnershipBasis::LogicalPathBinding
            }) {
                "declared_logical_bindings_and_observation_territories".into()
            } else if input.observation().ownerships().iter().all(|ownership| {
                ownership.authority()
                    == crate::implementation_observation::SourceOwnershipAuthority::DeclaredModule
            }) {
                "ccg_physical_module_containment".into()
            } else {
                "declared_modules_and_cargo_analysis_territories".into()
            },
            testing_authority: if input.project_id().is_some() {
                "ccg_verification_topology".into()
            } else {
                "test_governance_unbound".into()
            },
        },
    })
}

#[allow(clippy::too_many_arguments)]
fn coverage(
    source_files: usize,
    file_coverage: &[FileCoverageRecord],
    packages: &[ProgramPackage],
    nominal_types: &[NominalType],
    impls: &[ProgramImpl],
    symbols: &[ExecutableSymbol],
    calls: &[ProgramCall],
    transfers: &[ValueTransfer],
    transformations: &[TypeTransformation],
    state_reads: &[StateRead],
    mutations: &[ProgramMutation],
    module_boundaries: &[CrossModuleCall],
    topology: &CallTopology,
) -> ProgramCoverage {
    let count_calls = |state| calls.iter().filter(|call| call.state == state).count();
    ProgramCoverage {
        source_files,
        observed_source_files: file_coverage.iter().filter(|item| item.observed).count(),
        opened_source_files: file_coverage.iter().filter(|item| item.opened).count(),
        parsed_source_files: file_coverage.iter().filter(|item| item.parsed).count(),
        symbol_bearing_source_files: file_coverage
            .iter()
            .filter(|item| item.symbol_bearing)
            .count(),
        packages: packages.len(),
        executable_symbols: symbols.len(),
        nominal_types: nominal_types.len(),
        nominal_structs: nominal_types
            .iter()
            .filter(|item| item.kind == NominalTypeKind::Struct)
            .count(),
        nominal_enums: nominal_types
            .iter()
            .filter(|item| item.kind == NominalTypeKind::Enum)
            .count(),
        nominal_traits: nominal_types
            .iter()
            .filter(|item| item.kind == NominalTypeKind::Trait)
            .count(),
        nominal_type_aliases: nominal_types
            .iter()
            .filter(|item| item.kind == NominalTypeKind::TypeAlias)
            .count(),
        nominal_fields: nominal_types
            .iter()
            .map(|item| {
                item.fields.len()
                    + item
                        .variants
                        .iter()
                        .map(|variant| variant.fields.len())
                        .sum::<usize>()
            })
            .sum(),
        nominal_variants: nominal_types.iter().map(|item| item.variants.len()).sum(),
        impls: impls.len(),
        production_symbols: symbols
            .iter()
            .filter(|symbol| symbol.classification == SymbolClassification::Production)
            .count(),
        testing_symbols: symbols
            .iter()
            .filter(|symbol| symbol.classification == SymbolClassification::Testing)
            .count(),
        production_capable_symbols: symbols
            .iter()
            .filter(|symbol| symbol.execution_provenance == ExecutionProvenance::ProductionCapable)
            .count(),
        test_only_symbols: symbols
            .iter()
            .filter(|symbol| symbol.execution_provenance == ExecutionProvenance::TestOnly)
            .count(),
        unknown_provenance_symbols: symbols
            .iter()
            .filter(|symbol| symbol.execution_provenance == ExecutionProvenance::Unknown)
            .count(),
        free_functions: count_symbols(symbols, ExecutableSymbolKind::FreeFunction),
        associated_functions: count_symbols(symbols, ExecutableSymbolKind::AssociatedFunction),
        inherent_methods: count_symbols(symbols, ExecutableSymbolKind::InherentMethod),
        trait_method_declarations: count_symbols(
            symbols,
            ExecutableSymbolKind::TraitMethodDeclaration,
        ),
        trait_method_implementations: count_symbols(
            symbols,
            ExecutableSymbolKind::TraitMethodImplementation,
        ),
        resolved_static_calls: count_calls(CallResolutionState::ResolvedStatic),
        external_calls: count_calls(CallResolutionState::External),
        dynamic_dispatch_calls: count_calls(CallResolutionState::DynamicDispatch),
        unresolved_calls: count_calls(CallResolutionState::Unresolved),
        unsupported_calls: count_calls(CallResolutionState::Unsupported),
        invalid_calls: count_calls(CallResolutionState::Invalid),
        cross_module_calls: module_boundaries.len(),
        cross_package_calls: topology.cross_package_calls.len(),
        recursive_components: topology
            .strongly_connected_components
            .iter()
            .filter(|component| component.recursive)
            .count(),
        value_transfers: transfers.len(),
        transformations: transformations.len(),
        state_reads: state_reads.len(),
        mutations: mutations.len(),
        resolved_mutations: mutations
            .iter()
            .filter(|item| item.resolution == PlaceResolutionState::ResolvedExact)
            .count(),
        uncertain_mutations: mutations
            .iter()
            .filter(|item| item.resolution != PlaceResolutionState::ResolvedExact)
            .count(),
    }
}

fn resolution_summary(calls: &[ProgramCall], fixed_point_iterations: usize) -> ResolutionSummary {
    let count = |state| calls.iter().filter(|call| call.state == state).count();
    let mut reasons = BTreeMap::new();
    for call in calls {
        if let Some(reason) = call.reason {
            let key = serde_json::to_value(reason)
                .expect("resolution reason serializes")
                .as_str()
                .expect("resolution reason is a string")
                .to_owned();
            *reasons.entry(key).or_insert(0) += 1;
        }
    }
    ResolutionSummary {
        resolved_static: count(CallResolutionState::ResolvedStatic),
        external: count(CallResolutionState::External),
        dynamic_dispatch: count(CallResolutionState::DynamicDispatch),
        unresolved: count(CallResolutionState::Unresolved),
        unsupported: count(CallResolutionState::Unsupported),
        invalid: count(CallResolutionState::Invalid),
        reasons,
        fixed_point_iterations,
    }
}

fn count_symbols(symbols: &[ExecutableSymbol], kind: ExecutableSymbolKind) -> usize {
    symbols.iter().filter(|symbol| symbol.kind == kind).count()
}

pub(crate) fn canonical_fact_id(prefix: &str, value: &impl Serialize) -> String {
    let bytes = serde_json::to_vec(value).expect("PSM fact identity material is serializable");
    format!("{prefix}:sha256:{:x}", Sha256::digest(bytes))
}

pub(crate) fn symbol_index(symbols: &[ExecutableSymbol]) -> BTreeMap<&str, &ExecutableSymbol> {
    symbols
        .iter()
        .map(|symbol| (symbol.id.as_str(), symbol))
        .collect()
}

/// Explains why PSM compilation could not establish coherent source facts.
#[derive(Debug)]
pub enum ProgramSemanticError {
    /// Snapshot-bound bytes do not match their stabilized identity.
    Observation(ImplementationObservationError),
    /// One Cargo manifest could not be interpreted.
    InvalidCargoManifest {
        /// Canonical repository-relative manifest path.
        path: String,
        /// Structural TOML parse error.
        source: toml::de::Error,
    },
    /// One Rust source artifact was not valid UTF-8.
    NonUtf8Rust(String),
    /// One Rust source artifact could not be structurally parsed.
    InvalidRustSource {
        /// Canonical repository-relative source path.
        path: String,
        /// Structural Rust parse error.
        source: syn::Error,
    },
    /// A governed source artifact had no unique physical Module owner.
    MissingSourceOwner(String),
    /// A Cargo target referenced a source artifact absent from the snapshot.
    MissingTargetSource(String),
    /// A module source is ambiguous or needs compiler selection.
    UnresolvedModule(String),
    /// A requested target does not occur in the observed Cargo package graph.
    UnknownTargetContext(String),
    /// A target selection lacks a portable manifest or exact toolchain context.
    InvalidTargetContext(String),
    /// Multiple observed Cargo targets match the caller's selection.
    AmbiguousTargetContext(String),
    /// Application source selection attempted to cross into the reserved control namespace.
    ControlNamespaceApplicationSource(String),
    /// PSM cross-Module calls lacked the broader observation edge they imply.
    AnalyzerDisagreement(Vec<String>),
    /// Verified native facts could not lower to a coherent executable graph.
    NativeGraph(String),
}

impl Display for ProgramSemanticError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Observation(error) => write!(formatter, "snapshot-bound input failed: {error}"),
            Self::InvalidCargoManifest { path, source } => {
                write!(formatter, "Cargo manifest `{path}` is invalid: {source}")
            }
            Self::NonUtf8Rust(path) => write!(formatter, "Rust source `{path}` is not UTF-8"),
            Self::InvalidRustSource { path, source } => {
                write!(formatter, "Rust source `{path}` is invalid: {source}")
            }
            Self::MissingSourceOwner(path) => {
                write!(
                    formatter,
                    "Rust source `{path}` has no physical Module owner"
                )
            }
            Self::UnresolvedModule(detail) => write!(formatter, "unresolved Rust module: {detail}"),
            Self::MissingTargetSource(path) => {
                write!(
                    formatter,
                    "Cargo target source `{path}` is absent from the snapshot"
                )
            }
            Self::InvalidTargetContext(target) => {
                write!(formatter, "invalid Cargo context for '{target}'")
            }
            Self::AmbiguousTargetContext(target) => write!(
                formatter,
                "ambiguous Cargo target '{target}' across observed inputs"
            ),
            Self::UnknownTargetContext(target) => {
                write!(
                    formatter,
                    "selected Cargo target `{target}` is not observed"
                )
            }
            Self::ControlNamespaceApplicationSource(path) => write!(
                formatter,
                "application source `{path}` is beneath the reserved __fortress control namespace"
            ),
            Self::AnalyzerDisagreement(edges) => write!(
                formatter,
                "PSM cross-Module call projection disagrees with Implementation Observation: {}",
                edges.join("; ")
            ),
            Self::NativeGraph(reason) => {
                write!(formatter, "native graph lowering failed: {reason}")
            }
        }
    }
}

impl Error for ProgramSemanticError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Observation(error) => Some(error),
            Self::InvalidCargoManifest { source, .. } => Some(source),
            Self::InvalidRustSource { source, .. } => Some(source),
            Self::NonUtf8Rust(_)
            | Self::MissingSourceOwner(_)
            | Self::UnresolvedModule(_)
            | Self::MissingTargetSource(_)
            | Self::UnknownTargetContext(_)
            | Self::InvalidTargetContext(_)
            | Self::AmbiguousTargetContext(_)
            | Self::ControlNamespaceApplicationSource(_)
            | Self::AnalyzerDisagreement(_)
            | Self::NativeGraph(_) => None,
        }
    }
}

impl From<ImplementationObservationError> for ProgramSemanticError {
    fn from(error: ImplementationObservationError) -> Self {
        Self::Observation(error)
    }
}
