//! Conservative typestate and transitive effect analysis over canonical PSM facts.

pub(crate) const PROGRAM_STATE_RULE_SOURCE: &str = include_str!("../_data/program_state_rule.json");
pub(crate) const PROGRAM_EFFECT_RULE_SOURCE: &str =
    include_str!("../_data/program_effect_rule.json");

#[path = "native_filesystem.rs"]
mod native_filesystem;
pub(crate) use native_filesystem::{
    go_environment_catalog_source_ref, project_go_environment_reads,
};
#[path = "operation_effect.rs"]
mod operation_effect;
#[path = "state_contract.rs"]
mod state_contract;
#[path = "summary.rs"]
mod summary;

#[path = "field_projection.rs"]
mod field_projection;

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::{self, Display, Formatter};
use std::sync::Arc;

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::finding::{
    CanonicalFinding, EvaluatorProvenance, FindingCategory, FindingError, FindingLocation,
    FindingOccurrence, RuleFindingDefinition, SourceSpan,
};
use crate::program_semantics::{
    CallResolutionState, CallSiteEvidence, ExecutableSymbol, ExecutionProvenance, ProgramBody,
    ProgramCall, ProgramExpression, ProgramMutation, ProgramPlace, ProgramSemanticModel,
    ProgramStatement, ProgramType, rust_operation_site_id,
};
use crate::semantic_analysis::{
    DomainSpecification, FunctionContract, FunctionEffect, ResolvedFunctionContracts,
    SemanticAnalysisEvaluation, SemanticDomain, resolve_domain,
};
use field_projection::{FIELD_PROJECTION_SCRATCH_BYTES, field_projection_index, symbol_fields};
use operation_effect::{OperationEffectClassification, classify_operation};

pub(crate) use native_filesystem::native_filesystem_catalog_source_ref;
pub use native_filesystem::{
    HypotheticalPythonEnvironmentProjection, HypotheticalPythonFilesystemCall,
    HypotheticalPythonFilesystemProjection, HypotheticalPythonOperationCall, NativeFilesystemBatch,
    NativeFilesystemBinding, NativeFilesystemCall, NativeFilesystemCallee,
    NativeFilesystemDisposition, NativeFilesystemError, NativeFilesystemLanguage,
    NativeFilesystemOperation, NativeFilesystemProjection, NativeFilesystemSite,
    project_hypothetical_python_environment, project_hypothetical_python_filesystem,
    project_native_filesystem_effects, python_environment_catalog_source_ref,
};

pub use summary::{
    OperationSummary, OperationSummaryCatalog, OperationSummaryError, SummaryAcceptance,
    SummaryAuthorityClass, SummaryCompleteness, SummaryContext, SummaryEffectBound, SummaryOutcome,
    SummaryPremise, SummaryTargetFeaturesConstraints,
};

pub use state_contract::{
    ResolvedState, ResolvedStateContracts, ResolvedStatePredicate, ResolvedStateType,
    STATE_CONTRACT_SCHEMA, STATE_CONTRACT_SCHEMA_VERSION, StateContractError, StateContractSource,
    canonicalize_state_contract_json, load_state_contracts,
};

/// Canonical State & Effect Analysis schema identity.
pub const STATE_EFFECT_ANALYSIS_SCHEMA: &str = "urn:fortress:schema:v5:state-effect-analysis";
/// Canonical State & Effect Analysis schema version.
pub const STATE_EFFECT_ANALYSIS_SCHEMA_VERSION: u16 = 5;
/// Semantic version of the shared state/effect analyzer.
pub const STATE_EFFECT_ANALYSIS_VERSION: &str = "5.0.1";
const NATIVE_EFFECT_UPPER_BOUND: &str = "unsupported_construct:native_effect_upper_bound";
/// Shared field membership and policy checks from native graph observations.
const NATIVE_FIELD_EFFECT_VERSION: &str = "5.2.0";
const NATIVE_SCALAR_EFFECT_VERSION: &str = "5.3.0";
/// Stable analyzer identity.
pub const STATE_EFFECT_ANALYZER_ID: &str = "fortress-state-effect-analysis";
/// Normative typestate rule identity.
pub const PROGRAM_STATE_RULE_ID: &str = "PROGRAM-STATE-001";
/// Normative effect-policy rule identity.
pub const PROGRAM_EFFECT_RULE_ID: &str = "PROGRAM-EFFECT-001";

const UNSUPPORTED_SEMANTICS: &[&str] = &[
    "arbitrary_heap_graph_analysis",
    "concurrency_interleavings",
    "database_transaction_state",
    "external_failure_contracts",
    "general_alias_analysis",
    "global_static_state_proof",
    "interior_mutability_theorem_proving",
    "lock_deadlock_analysis",
    "nonliteral_integer_divisor_range",
    "open_options_mode_inference",
    "panic_from_arbitrary_user_implementations",
    "randomness_from_user_seeded_generators",
    "symbolic_execution",
    "unsafe_alias_proof",
];

const EFFECTS: [FunctionEffect; 18] = [
    FunctionEffect::ReceiverStateRead,
    FunctionEffect::ReceiverStateWrite,
    FunctionEffect::OwnedStateRead,
    FunctionEffect::OwnedStateWrite,
    FunctionEffect::ExternalInteraction,
    FunctionEffect::FilesystemRead,
    FunctionEffect::FilesystemWrite,
    FunctionEffect::NetworkConnect,
    FunctionEffect::NetworkListen,
    FunctionEffect::NetworkIo,
    FunctionEffect::ProcessSpawn,
    FunctionEffect::EnvironmentRead,
    FunctionEffect::EnvironmentWrite,
    FunctionEffect::TimeWallRead,
    FunctionEffect::TimeMonotonicRead,
    FunctionEffect::RandomRead,
    FunctionEffect::MayPanic,
    FunctionEffect::UnsafeExecution,
];

/// Stable semantic family for one effect identity.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectFamily {
    /// Governed receiver or owned state.
    State,
    /// Filesystem namespace, content, or metadata.
    Filesystem,
    /// Network endpoints and transfer.
    Network,
    /// Operating-system processes.
    Process,
    /// Process environment authority.
    Environment,
    /// Wall or monotonic clocks.
    Time,
    /// Nondeterministic random input.
    Randomness,
    /// Failure by Rust panic/unwind boundary.
    Panic,
    /// Rust unsafe execution boundary.
    Unsafe,
    /// Externally identified but operationally unclassified behavior.
    External,
}

/// Language-neutral architectural resource class implied by an observed effect.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub enum EffectCapability {
    /// Filesystem authority.
    #[serde(rename = "filesystem")]
    Filesystem,
    /// Outbound network initiation.
    #[serde(rename = "network.client")]
    NetworkClient,
    /// Inbound network exposure.
    #[serde(rename = "network.server")]
    NetworkServer,
    /// Network byte transfer without a narrower endpoint role.
    #[serde(rename = "network.io")]
    NetworkIo,
    /// Operating-system process execution.
    #[serde(rename = "process.execution")]
    ProcessExecution,
    /// Process environment access.
    #[serde(rename = "environment")]
    Environment,
    /// Clock access.
    #[serde(rename = "time")]
    Time,
    /// Nondeterministic random input.
    #[serde(rename = "randomness")]
    Randomness,
    /// Execution across a Rust unsafe boundary.
    #[serde(rename = "unsafe.execution")]
    UnsafeExecution,
}

impl EffectCapability {
    /// Returns the stable capability identity.
    #[must_use]
    pub const fn stable_id(self) -> &'static str {
        match self {
            Self::Filesystem => "filesystem",
            Self::NetworkClient => "network.client",
            Self::NetworkServer => "network.server",
            Self::NetworkIo => "network.io",
            Self::ProcessExecution => "process.execution",
            Self::Environment => "environment",
            Self::Time => "time",
            Self::Randomness => "randomness",
            Self::UnsafeExecution => "unsafe.execution",
        }
    }

    /// Resolves one exact stable capability identity.
    #[must_use]
    pub fn from_stable_id(value: &str) -> Option<Self> {
        [
            Self::Filesystem,
            Self::NetworkClient,
            Self::NetworkServer,
            Self::NetworkIo,
            Self::ProcessExecution,
            Self::Environment,
            Self::Time,
            Self::Randomness,
            Self::UnsafeExecution,
        ]
        .into_iter()
        .find(|capability| capability.stable_id() == value)
    }
}

/// Returns the architectural capability consequence for an effect, when one exists.
#[must_use]
pub const fn capability_for_effect(effect: FunctionEffect) -> Option<EffectCapability> {
    match effect {
        FunctionEffect::FilesystemRead | FunctionEffect::FilesystemWrite => {
            Some(EffectCapability::Filesystem)
        }
        FunctionEffect::NetworkConnect => Some(EffectCapability::NetworkClient),
        FunctionEffect::NetworkListen => Some(EffectCapability::NetworkServer),
        FunctionEffect::NetworkIo => Some(EffectCapability::NetworkIo),
        FunctionEffect::ProcessSpawn => Some(EffectCapability::ProcessExecution),
        FunctionEffect::EnvironmentRead | FunctionEffect::EnvironmentWrite => {
            Some(EffectCapability::Environment)
        }
        FunctionEffect::TimeWallRead | FunctionEffect::TimeMonotonicRead => {
            Some(EffectCapability::Time)
        }
        FunctionEffect::RandomRead => Some(EffectCapability::Randomness),
        FunctionEffect::UnsafeExecution => Some(EffectCapability::UnsafeExecution),
        FunctionEffect::ReceiverStateRead
        | FunctionEffect::ReceiverStateWrite
        | FunctionEffect::OwnedStateRead
        | FunctionEffect::OwnedStateWrite
        | FunctionEffect::ExternalInteraction
        | FunctionEffect::MayPanic => None,
    }
}

/// One stable ontology entry emitted with every State/Effect model.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct EffectDescriptor {
    id: String,
    family: EffectFamily,
    operation: String,
    capability: Option<EffectCapability>,
}

impl EffectDescriptor {
    /// Returns the registry's stable effect identity.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Returns the registry's architectural capability membership.
    #[must_use]
    pub const fn capability(&self) -> Option<EffectCapability> {
        self.capability
    }
}

/// Whether one operation identity was classified by the supported ontology.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum OperationClassificationState {
    /// One or more supported effects were derived.
    Supported,
    /// The exact operation is known not to produce a modeled operational effect.
    NotApplicable,
    /// No exact operation target was available.
    Unresolved,
    /// An exact operation target exists but has no supported classification.
    Unsupported,
}

/// Snapshot-bound result of attempting to classify one call operation.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct OperationClassificationEvidence {
    operation: Option<String>,
    state: OperationClassificationState,
    effects: Vec<FunctionEffect>,
    authority: String,
    reason: String,
    path: String,
    line: u32,
    column: u32,
}

/// Whether effect evidence is direct at the summary symbol or propagated through calls.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EffectEvidenceKind {
    /// Directly observed in the executable body.
    Direct,
    /// Propagated through one or more resolved static calls.
    Transitive,
}

/// Independent epistemic coverage for one state/effect property.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum StateEffectCoverage {
    /// The supported facts prove the property.
    Proven,
    /// Some supported facts are known but opaque behavior remains.
    Partial,
    /// Required state/effect identity is unavailable.
    Unknown,
    /// The semantic class is outside v1.
    Unsupported,
}

/// Conservative classification of one modeled nominal state.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(tag = "kind", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TypestateClassification {
    /// Exactly one declared state contains every possible field value.
    Exact {
        /// Stable identity of the only possible state.
        state: String,
    },
    /// More than one declared state remains possible.
    Possible {
        /// Sorted stable identities of all possible states.
        states: Vec<String>,
    },
    /// Known concrete domains match no declared state.
    Unclassified,
    /// Missing/invalidated field identity prevents classification.
    Unknown,
}

/// One exact source or transitive cause for an effect.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct EffectEvidence {
    effect: FunctionEffect,
    capability: Option<EffectCapability>,
    kind: EffectEvidenceKind,
    entry_symbol: String,
    entry_execution_provenance: ExecutionProvenance,
    source_symbol: String,
    source_execution_provenance: ExecutionProvenance,
    operation: String,
    operation_site_id: String,
    classification_authority: String,
    path: String,
    line: u32,
    column: u32,
    call_chain: Vec<String>,
}

/// One function's compositional state/effect summary.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct StateEffectSummary {
    symbol: String,
    stateful: bool,
    input_receiver_state: Option<TypestateClassification>,
    output_receiver_state: Option<TypestateClassification>,
    field_reads: Vec<String>,
    field_writes: Vec<String>,
    direct_effects: Vec<FunctionEffect>,
    transitive_effects: Vec<FunctionEffect>,
    direct_capabilities: Vec<EffectCapability>,
    transitive_capabilities: Vec<EffectCapability>,
    effect_evidence: Vec<EffectEvidence>,
    operation_classifications: Vec<OperationClassificationEvidence>,
    operation_summaries: Vec<OperationSummaryEvidence>,
    state_preconditions: StateEffectCoverage,
    state_postconditions: StateEffectCoverage,
    effects: StateEffectCoverage,
    uncertainty: Vec<String>,
}

/// Exact instantiated dependency authority at one PSM-established operation site.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct OperationSummaryEvidence {
    operation_site_id: String,
    operation: String,
    context: SummaryContext,
    observation_refs: Vec<String>,
    outcome: SummaryOutcome,
}

impl OperationSummaryEvidence {
    /// Binds actual context observations and all instantiated premise authority.
    ///
    /// # Panics
    /// Panics only if the fixed in-memory evidence representation cannot serialize.
    #[must_use]
    pub fn digest(&self) -> String {
        format!(
            "sha256:{:x}",
            Sha256::digest(serde_json::to_vec(self).expect("summary evidence serializes"))
        )
    }

    /// Returns trusted observation references for the actual dependency configuration.
    #[must_use]
    pub fn observation_refs(&self) -> &[String] {
        &self.observation_refs
    }
    /// Returns the PSM operation site, independent of source coordinates.
    #[must_use]
    pub fn operation_site_id(&self) -> &str {
        &self.operation_site_id
    }

    /// Returns the exact external operation supplied by Program Semantics.
    #[must_use]
    pub fn operation(&self) -> &str {
        &self.operation
    }

    /// Returns bound authority, disclosed assumptions, premises and unresolved reasons.
    #[must_use]
    pub const fn outcome(&self) -> &SummaryOutcome {
        &self.outcome
    }
}

/// Trusted caller inputs for one actual call-site instantiation.
///
/// Repository catalog bytes cannot supply these inputs or grant acceptance.
#[derive(Clone, Debug, Serialize)]
pub struct OperationSummaryInstantiation {
    /// Exact externally established source, version, target, features and types.
    pub context: SummaryContext,
    /// Canonical references establishing this actual source/configuration/type context.
    pub context_observation_refs: Vec<String>,
    /// Actual callback and destructor upper bounds, with their proof references.
    pub premises: BTreeMap<String, SummaryPremise>,
    /// Explicit profile-bound assumption acceptance, when selected by the caller.
    pub acceptance: Option<SummaryAcceptance>,
}

impl StateEffectSummary {
    /// Returns the governed executable symbol.
    #[must_use]
    pub fn symbol(&self) -> &str {
        &self.symbol
    }

    /// Returns direct observed effects.
    #[must_use]
    pub fn direct_effects(&self) -> &[FunctionEffect] {
        &self.direct_effects
    }

    /// Returns the transitive effect closure.
    #[must_use]
    pub fn transitive_effects(&self) -> &[FunctionEffect] {
        &self.transitive_effects
    }

    /// Returns direct architectural capability consequences.
    #[must_use]
    pub fn direct_capabilities(&self) -> &[EffectCapability] {
        &self.direct_capabilities
    }

    /// Returns transitive architectural capability consequences.
    #[must_use]
    pub fn transitive_capabilities(&self) -> &[EffectCapability] {
        &self.transitive_capabilities
    }

    /// Returns inferred receiver output state.
    #[must_use]
    pub const fn output_receiver_state(&self) -> Option<&TypestateClassification> {
        self.output_receiver_state.as_ref()
    }

    /// Returns the admitted receiver state classification.
    #[must_use]
    pub const fn input_receiver_state(&self) -> Option<&TypestateClassification> {
        self.input_receiver_state.as_ref()
    }

    /// Returns the state-postcondition coverage for the transition.
    #[must_use]
    pub const fn state_postcondition_coverage(&self) -> StateEffectCoverage {
        self.state_postconditions
    }

    /// Returns exact direct and transitive effect evidence.
    #[must_use]
    pub fn effect_evidence(&self) -> &[EffectEvidence] {
        &self.effect_evidence
    }

    /// Returns direct operation-classification results, including unresolved coverage.
    #[must_use]
    pub fn operation_classifications(&self) -> &[OperationClassificationEvidence] {
        &self.operation_classifications
    }

    /// Returns every externally resolved site's summary outcome, including no-summary opacity.
    #[must_use]
    pub fn operation_summaries(&self) -> &[OperationSummaryEvidence] {
        &self.operation_summaries
    }

    pub(crate) fn has_unresolved_write(&self) -> bool {
        self.uncertainty
            .iter()
            .any(|reason| reason == "alias_or_unsupported_mutation")
    }

    /// Returns claim-relevant uncertainty propagated through resolved call edges.
    #[must_use]
    pub fn uncertainty(&self) -> &[String] {
        &self.uncertainty
    }
}

impl OperationClassificationEvidence {
    /// Returns the stable external operation identity when resolved.
    #[must_use]
    pub fn operation(&self) -> Option<&str> {
        self.operation.as_deref()
    }

    /// Returns the truthful classifier coverage state.
    #[must_use]
    pub const fn state(&self) -> OperationClassificationState {
        self.state
    }

    /// Returns effects derived by the canonical operation classifier.
    #[must_use]
    pub fn effects(&self) -> &[FunctionEffect] {
        &self.effects
    }

    /// Returns canonical repository-relative source evidence.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }
}

impl EffectEvidence {
    /// Returns the effect supported by this evidence.
    #[must_use]
    pub const fn effect(&self) -> FunctionEffect {
        self.effect
    }

    /// Returns the capability consequence when this effect requires one.
    #[must_use]
    pub const fn capability(&self) -> Option<EffectCapability> {
        self.capability
    }

    /// Returns whether evidence is direct or transitively propagated.
    #[must_use]
    pub const fn kind(&self) -> EffectEvidenceKind {
        self.kind
    }

    /// Returns the executable where the effect originates.
    #[must_use]
    pub fn source_symbol(&self) -> &str {
        &self.source_symbol
    }

    /// Returns the summary entry symbol receiving this evidence.
    #[must_use]
    pub fn entry_symbol(&self) -> &str {
        &self.entry_symbol
    }

    /// Returns execution provenance for the entry path receiving this effect.
    #[must_use]
    pub const fn entry_execution_provenance(&self) -> ExecutionProvenance {
        self.entry_execution_provenance
    }

    /// Returns execution provenance for the direct operation's source symbol.
    #[must_use]
    pub const fn source_execution_provenance(&self) -> ExecutionProvenance {
        self.source_execution_provenance
    }

    /// Returns the semantic operation that directly caused the effect.
    #[must_use]
    pub fn operation(&self) -> &str {
        &self.operation
    }

    /// Returns the stable source-coordinate-independent direct operation-site identity.
    #[must_use]
    pub fn operation_site_id(&self) -> &str {
        &self.operation_site_id
    }

    /// Returns the resolved static call chain from entry to direct origin.
    #[must_use]
    pub fn call_chain(&self) -> &[String] {
        &self.call_chain
    }

    /// Returns canonical repository-relative provenance.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Returns the one-based evidence line.
    #[must_use]
    pub const fn line(&self) -> u32 {
        self.line
    }

    /// Returns the one-based evidence column.
    #[must_use]
    pub const fn column(&self) -> u32 {
        self.column
    }

    /// Returns the semantic authority that classified the operation.
    #[must_use]
    pub fn classification_authority(&self) -> &str {
        &self.classification_authority
    }
}

/// Supported state/effect contradiction category.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StateEffectViolationKind {
    /// Call receiver may not satisfy a callee state precondition.
    StatePrecondition,
    /// Function implementation may not satisfy a state postcondition.
    StatePostcondition,
    /// Supported direct or transitive effect is outside policy.
    ForbiddenEffect,
}

/// One exact supported contradiction.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct StateEffectViolation {
    id: String,
    rule_id: String,
    kind: StateEffectViolationKind,
    symbol: String,
    related_symbol: Option<String>,
    message: String,
    counter_states: Vec<String>,
    forbidden_effect: Option<FunctionEffect>,
    evidence: Vec<String>,
    path: String,
    line: u32,
    column: u32,
}

/// Aggregate state/effect counts.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct StateEffectCoverageSummary {
    functions: usize,
    stateful_functions: usize,
    modeled_types: usize,
    modeled_states: usize,
    exact_states: usize,
    possible_states: usize,
    unclassified_states: usize,
    unknown_states: usize,
    state_precondition_checks: usize,
    state_postcondition_checks: usize,
    effect_policy_checks: usize,
    alias_escape_uncertainties: usize,
    effect_fixed_point_iterations: usize,
    violations: usize,
}

impl StateEffectCoverageSummary {
    /// Returns supported contradiction count.
    #[must_use]
    pub const fn violations(self) -> usize {
        self.violations
    }

    /// Returns analyzed function count.
    #[must_use]
    pub const fn functions(self) -> usize {
        self.functions
    }
}

/// Canonical State & Effect Analysis v1 derived Info.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct StateEffectAnalysisModel {
    #[serde(skip)]
    digest_memo: crate::program_semantics::ModelDigestMemo,
    #[serde(rename = "$schema")]
    schema: String,
    schema_version: u16,
    semantic_version: String,
    project_id: Option<String>,
    psm_digest: String,
    semantic_analysis_digest: String,
    state_contract_digest: String,
    function_contract_digest: String,
    operation_summary_catalog_digest: String,
    effect_catalog: Vec<EffectDescriptor>,
    summaries: Vec<StateEffectSummary>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    native_operation_effects: Vec<native_filesystem::NativeOperationEffect>,
    violations: Vec<StateEffectViolation>,
    direct_effect_counts: BTreeMap<String, usize>,
    transitive_effect_counts: BTreeMap<String, usize>,
    direct_capability_counts: BTreeMap<String, usize>,
    transitive_capability_counts: BTreeMap<String, usize>,
    coverage: StateEffectCoverageSummary,
    unsupported_semantics: Vec<String>,
}

impl StateEffectAnalysisModel {
    /// Returns the immutable upstream semantic analysis digest binding.
    #[must_use]
    pub fn semantic_analysis_digest(&self) -> &str {
        &self.semantic_analysis_digest
    }

    /// Returns the exact PSM identity consumed by this immutable analysis.
    #[must_use]
    pub fn psm_digest(&self) -> &str {
        &self.psm_digest
    }

    /// Returns the exact summary authority used independently of PSM identity.
    #[must_use]
    pub fn operation_summary_catalog_digest(&self) -> &str {
        &self.operation_summary_catalog_digest
    }
    /// Returns the closed ontology represented by this model.
    #[must_use]
    pub fn effect_catalog(&self) -> &[EffectDescriptor] {
        &self.effect_catalog
    }
    /// Check normal-return state guarantees independently of effect policies.
    /// Until receiver call composition
    /// is supported, require every stateful operation to be a direct exit store.
    pub(crate) fn proves_native_state(
        &self,
        graph: &crate::program_semantics::native_graph::NativeLanguageGraph,
    ) -> bool {
        let methods = graph
            .symbols
            .iter()
            .filter(|s| s.kind == "METHOD")
            .map(|s| s.id.as_str())
            .collect::<BTreeSet<_>>();
        if methods.is_empty()
            || graph.effect_calls().any(|call| {
                methods.contains(call.caller.as_str())
                    || call.callee.as_deref().is_none_or(|id| methods.contains(id))
            })
        {
            return false;
        }
        let mut exits = BTreeSet::new();
        for access in &graph.state_accesses {
            if !methods.contains(access.symbol.as_str())
                || !access.receiver
                || access.read
                || !access.write
                || access.exit_bool.is_none()
            {
                return false;
            }
            exits.insert(access.symbol.as_str());
        }
        if exits != methods {
            return false;
        }
        let summaries = self
            .summaries
            .iter()
            .map(|s| (s.symbol(), s))
            .collect::<BTreeMap<_, _>>();
        graph.symbols.iter().all(|symbol| {
            let Some(summary) = summaries.get(symbol.id.as_str()) else {
                return false;
            };
            if !methods.contains(symbol.id.as_str()) {
                return summary.uncertainty.is_empty() && !summary.stateful;
            }
            summary.stateful
                && summary.state_postconditions == StateEffectCoverage::Proven
                && matches!(
                    summary.output_receiver_state,
                    Some(TypestateClassification::Exact { .. })
                )
                && summary
                    .direct_effects
                    .contains(&FunctionEffect::ReceiverStateWrite)
                && summary.direct_effects.iter().all(|e| {
                    matches!(
                        e,
                        FunctionEffect::ReceiverStateWrite | FunctionEffect::MayPanic
                    )
                })
                && summary
                    .uncertainty
                    .iter()
                    .all(|reason| reason == NATIVE_EFFECT_UPPER_BOUND)
        })
    }

    pub(crate) fn covers_native_bodies(
        &self,
        graph: &crate::program_semantics::native_graph::NativeLanguageGraph,
        require_policy: bool,
    ) -> bool {
        let covered = self
            .summaries
            .iter()
            .map(|summary| (summary.symbol(), summary))
            .collect::<BTreeMap<_, _>>();
        graph.symbols.iter().all(|symbol| {
            let Some(summary) = covered.get(symbol.id.as_str()) else {
                return false;
            };
            if !summary.uncertainty.is_empty() {
                return false;
            }
            if let Some(predicate) = &symbol.test_predicate {
                // Selected tests have no authored purity policy. Require a closed
                // empty bound and check the actual production policy separately.
                return summary.direct_effects.is_empty()
                    && summary.transitive_effects.is_empty()
                    && covered.get(predicate.as_str()).is_some_and(|target| {
                        !require_policy || target.effects == StateEffectCoverage::Proven
                    });
            }
            !require_policy || summary.effects == StateEffectCoverage::Proven
        })
    }

    /// Binds each modeled native caller to the exact catalog supplying its evidence.
    pub(crate) fn native_catalog_dependencies(&self) -> impl Iterator<Item = (&str, &str)> {
        self.native_operation_effects
            .iter()
            .map(|site| (site.caller.as_str(), site.catalog_digest.as_str()))
    }

    /// Returns canonical summaries.
    #[must_use]
    pub fn summaries(&self) -> &[StateEffectSummary] {
        &self.summaries
    }

    /// Returns supported contradictions.
    #[must_use]
    pub fn violations(&self) -> &[StateEffectViolation] {
        &self.violations
    }

    /// Returns aggregate coverage.
    #[must_use]
    pub const fn coverage(&self) -> StateEffectCoverageSummary {
        self.coverage
    }

    /// Returns explicit unsupported semantic classes.
    #[must_use]
    pub fn unsupported_semantics(&self) -> &[String] {
        &self.unsupported_semantics
    }

    /// Serializes deterministic two-space JSON with one trailing LF.
    ///
    /// # Errors
    ///
    /// Returns a JSON error if serialization fails.
    pub fn to_canonical_json(&self) -> Result<String, serde_json::Error> {
        let mut json = serde_json::to_string_pretty(self)?;
        json.push('\n');
        Ok(json)
    }

    /// Computes SHA-256 over canonical bytes.
    ///
    /// # Errors
    ///
    /// Returns a JSON error if serialization fails.
    pub fn digest(&self) -> Result<String, serde_json::Error> {
        self.digest_memo.digest(self)
    }
}

/// Rule-facing state/effect evaluation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StateEffectAnalysisEvaluation {
    model: StateEffectAnalysisModel,
    state_findings: Vec<CanonicalFinding>,
    effect_findings: Vec<CanonicalFinding>,
}

impl StateEffectAnalysisEvaluation {
    /// Returns the canonical derived model.
    #[must_use]
    pub const fn model(&self) -> &StateEffectAnalysisModel {
        &self.model
    }

    /// Returns PROGRAM-STATE-001 findings.
    #[must_use]
    pub fn state_findings(&self) -> &[CanonicalFinding] {
        &self.state_findings
    }

    /// Returns PROGRAM-EFFECT-001 findings.
    #[must_use]
    pub fn effect_findings(&self) -> &[CanonicalFinding] {
        &self.effect_findings
    }
}

#[derive(Clone, Debug)]
struct EffectWork {
    direct: BTreeSet<FunctionEffect>,
    transitive: BTreeSet<FunctionEffect>,
    evidence: Arc<EffectEvidenceMap>,
    operations: BTreeSet<OperationClassificationEvidence>,
    operation_summaries: BTreeMap<String, OperationSummaryEvidence>,
    uncertain: EffectUncertainty,
}

// Prior synchronous rounds and retained units observe immutable reasons. A
// duplicate insertion must not detach that shared set or allocate another
// reason; a genuine insertion first copies it for the current round.
#[derive(Clone, Debug, Default)]
struct EffectUncertainty(Arc<BTreeSet<String>>);

impl EffectUncertainty {
    fn insert(&mut self, reason: String) -> bool {
        if self.0.contains(&reason) {
            return false;
        }
        Arc::make_mut(&mut self.0).insert(reason)
    }

    fn insert_borrowed(&mut self, reason: &str) -> bool {
        if self.0.contains(reason) {
            return false;
        }
        Arc::make_mut(&mut self.0).insert(reason.to_owned())
    }

    fn into_values(self) -> impl Iterator<Item = String> {
        Arc::unwrap_or_clone(self.0).into_iter()
    }
}

impl std::ops::Deref for EffectUncertainty {
    type Target = BTreeSet<String>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// Coordinator-owned direct seeds and exact closure-round trajectories.
///
/// Operational retention never substitutes for current canonical headers or
/// supplied premise authority.
#[derive(Clone, Default)]
pub struct StateEffectPreparation {
    binding_digest: String,
    symbols: BTreeSet<String>,
    edges: BTreeSet<(String, String)>,
    units: BTreeMap<String, PreparedEffectUnit>,
    accounted_bytes: usize,
}

impl fmt::Debug for StateEffectPreparation {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StateEffectPreparation")
            .field("units", &self.units.len())
            .field("cached_round_cardinality", &self.cached_round_cardinality())
            .field("accounted_bytes", &self.accounted_bytes)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug)]
struct PreparedEffectUnit {
    input_digest: String,
    direct: Arc<EffectWork>,
    rounds: Vec<Arc<PreparedEffectRound>>,
}

/// Operational limits on retained direct seeds and closure-round payloads.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct PreparationRetention {
    /// Conservative accounted allocation charge, independently from RSS.
    pub max_accounted_bytes: usize,
    /// Maximum retained symbol-round payload cardinality.
    pub max_round_values: usize,
}

impl Default for PreparationRetention {
    fn default() -> Self {
        Self {
            max_accounted_bytes: 128 * 1024 * 1024,
            max_round_values: 250_000,
        }
    }
}

#[derive(Clone, Debug)]
struct PreparedEffectRound {
    closure: EffectClosure,
    changed: bool,
}

#[derive(Clone, Debug)]
struct EffectClosure {
    transitive: BTreeSet<FunctionEffect>,
    evidence: Arc<EffectEvidenceMap>,
    uncertain: EffectUncertainty,
}

// A synchronous round observes an immutable prior map. Stable rounds and
// retained trajectories share that allocation; a changed witness copies it
// before publication into the current round. Canonical summaries still own
// their complete evidence, and retention charging remains conservative.
type EffectEvidenceMap =
    BTreeMap<FunctionEffect, BTreeMap<Arc<EffectWitnessKey>, Arc<EffectEvidence>>>;

impl EffectClosure {
    fn of(work: &EffectWork) -> Self {
        Self {
            transitive: work.transitive.clone(),
            evidence: work.evidence.clone(),
            uncertain: work.uncertain.clone(),
        }
    }

    fn apply(&self, work: &mut EffectWork) {
        work.transitive.clone_from(&self.transitive);
        work.evidence.clone_from(&self.evidence);
        work.uncertain.clone_from(&self.uncertain);
    }

    fn accounted_resident_bytes(&self) -> usize {
        effect_payload_charge(&self.evidence, &self.uncertain)
    }
}

fn effect_payload_charge(evidence: &EffectEvidenceMap, uncertain: &BTreeSet<String>) -> usize {
    evidence.values().flat_map(BTreeMap::values).fold(
        uncertain.iter().fold(512_usize, |charge, value| {
            charge.saturating_add(value.len().saturating_mul(8).saturating_add(128))
        }),
        |charge, evidence| {
            charge.saturating_add(
                serde_json::to_vec(evidence.as_ref())
                    .expect("effect evidence serializes")
                    .len()
                    .saturating_mul(8)
                    .saturating_add(512),
            )
        },
    )
}

impl StateEffectPreparation {
    /// Returns retained symbol-round payloads, including each direct seed round.
    #[must_use]
    pub fn cached_round_cardinality(&self) -> usize {
        self.units.values().map(|unit| unit.rounds.len()).sum()
    }

    /// Returns a conservative accounted allocation charge, not measured RSS.
    #[must_use]
    pub fn accounted_resident_bytes(&self) -> usize {
        self.accounted_bytes
    }
}

/// Actual direct-seed and closure work performed by one prepared request.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct StateEffectPreparationWork {
    /// Current state/policy summaries assembled through the cold producer.
    pub final_summaries_rebuilt: usize,
    /// Direct symbol units evaluated by the existing ordered event producer.
    pub rebuilt_direct_units: usize,
    /// Exact direct symbol units replayed from identical inputs.
    pub reused_direct_units: usize,
    /// Symbol-round closure payloads reconstructed by existing propagation.
    pub rebuilt_closure_rounds: usize,
    /// Exact prior symbol-round payloads and changed flags replayed.
    pub reused_closure_rounds: usize,
    /// Unchanged units propagated beyond their retained trajectory.
    pub extended_closure_rounds: usize,
    /// Static edge-rounds actually processed by closure propagation.
    pub rebuilt_edge_rounds: usize,
    /// Static edge-rounds whose complete consumer payload was replayed.
    pub reused_edge_rounds: usize,
    /// SCC-rounds containing reconstructed closure units.
    pub rebuilt_scc_rounds: usize,
    /// SCC-rounds entirely replayed from exact prior trajectories.
    pub reused_scc_rounds: usize,
    /// Prior units lacked a complete compatible dependency proof.
    pub full_reevaluation_required: bool,
    /// Operational explanations, excluded from canonical semantic bytes.
    pub fallback_reasons: Vec<String>,
}

/// A bounded witness edge in the static call graph. Deeper fan-in remains
/// represented by the provider summaries instead of multiplying full paths.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct EffectWitnessKey {
    kind: EffectEvidenceKind,
    operation_site_id: String,
    source_symbol: String,
    first_hop: Option<String>,
    entry_execution_provenance: ExecutionProvenance,
    source_execution_provenance: ExecutionProvenance,
}

impl EffectWitnessKey {
    fn of(item: &EffectEvidence) -> Self {
        Self {
            kind: item.kind,
            operation_site_id: item.operation_site_id.clone(),
            source_symbol: item.source_symbol.clone(),
            first_hop: item.call_chain.get(1).cloned(),
            entry_execution_provenance: item.entry_execution_provenance,
            source_execution_provenance: item.source_execution_provenance,
        }
    }
}

const TRANSITIVE_LIMIT_PER_EFFECT_AND_PROVENANCE: usize = 4;

fn insert_witness(
    evidence: &mut Arc<EffectEvidenceMap>,
    uncertain: &mut EffectUncertainty,
    candidate: EffectEvidence,
) -> bool {
    let key = EffectWitnessKey::of(&candidate);
    let witnesses = evidence.get(&candidate.effect);
    if let Some(existing) = witnesses.and_then(|witnesses| witnesses.get(&key)) {
        if candidate >= **existing {
            return false;
        }
        Arc::make_mut(evidence)
            .entry(candidate.effect)
            .or_default()
            .insert(Arc::new(key), Arc::new(candidate));
        return true;
    }
    if candidate.kind == EffectEvidenceKind::Transitive
        && let Some(witnesses) = witnesses
    {
        let mut group = witnesses.keys().filter(|existing| {
            existing.kind == EffectEvidenceKind::Transitive
                && existing.entry_execution_provenance == key.entry_execution_provenance
        });
        if group.clone().count() >= TRANSITIVE_LIMIT_PER_EFFECT_AND_PROVENANCE {
            let new_limit = uncertain.insert("analyser_limit:witness_budget_exhausted".into());
            let largest = group.next_back().expect("nonempty capped witness group");
            if key >= **largest {
                return new_limit;
            }
            let largest = largest.clone();
            let witnesses = Arc::make_mut(evidence).entry(candidate.effect).or_default();
            witnesses.remove(&largest);
            witnesses.insert(Arc::new(key), Arc::new(candidate));
            return true;
        }
    }
    Arc::make_mut(evidence)
        .entry(candidate.effect)
        .or_default()
        .insert(Arc::new(key), Arc::new(candidate));
    true
}

fn transitive_key_order(
    key: &EffectWitnessKey,
    item: &EffectEvidence,
    provenance: ExecutionProvenance,
) -> Ordering {
    let EffectWitnessKey {
        kind,
        operation_site_id,
        source_symbol,
        first_hop,
        entry_execution_provenance,
        source_execution_provenance,
    } = key;
    (
        *kind,
        operation_site_id.as_str(),
        source_symbol.as_str(),
        first_hop.as_deref(),
        *entry_execution_provenance,
        *source_execution_provenance,
    )
        .cmp(&(
            EffectEvidenceKind::Transitive,
            item.operation_site_id.as_str(),
            item.source_symbol.as_str(),
            item.call_chain.first().map(String::as_str),
            provenance,
            item.source_execution_provenance,
        ))
}

fn transitive_evidence_order(
    item: &EffectEvidence,
    caller: &str,
    provenance: ExecutionProvenance,
    existing: &EffectEvidence,
) -> Ordering {
    // Exhaustive destructuring prevents a new evidence field from silently
    // escaping this borrowed comparison. Order matches EffectEvidence::Ord.
    let EffectEvidence {
        effect,
        capability,
        kind: _,
        entry_symbol: _,
        entry_execution_provenance: _,
        source_symbol,
        source_execution_provenance,
        operation,
        operation_site_id,
        classification_authority,
        path,
        line,
        column,
        call_chain,
    } = item;
    (
        effect,
        capability,
        &EffectEvidenceKind::Transitive,
        caller,
        &provenance,
        source_symbol,
        source_execution_provenance,
    )
        .cmp(&(
            &existing.effect,
            &existing.capability,
            &existing.kind,
            existing.entry_symbol.as_str(),
            &existing.entry_execution_provenance,
            &existing.source_symbol,
            &existing.source_execution_provenance,
        ))
        .then_with(|| {
            (
                operation,
                operation_site_id,
                classification_authority,
                path,
                line,
                column,
            )
                .cmp(&(
                    &existing.operation,
                    &existing.operation_site_id,
                    &existing.classification_authority,
                    &existing.path,
                    &existing.line,
                    &existing.column,
                ))
        })
        .then_with(|| {
            std::iter::once(caller)
                .chain(call_chain.iter().map(String::as_str))
                .cmp(existing.call_chain.iter().map(String::as_str))
        })
}

fn transitive_witness_outcome_without_clone(
    evidence: &EffectEvidenceMap,
    uncertain: &mut EffectUncertainty,
    item: &EffectEvidence,
    caller: &str,
    provenance: ExecutionProvenance,
) -> Option<bool> {
    let witnesses = evidence.get(&item.effect)?;
    if let Some(existing) = witnesses
        .iter()
        .find(|(key, _)| transitive_key_order(key, item, provenance).is_eq())
        .map(|(_, existing)| existing)
    {
        return (!transitive_evidence_order(item, caller, provenance, existing).is_lt())
            .then_some(false);
    }
    let mut group = witnesses.keys().filter(|key| {
        key.kind == EffectEvidenceKind::Transitive && key.entry_execution_provenance == provenance
    });
    if group.clone().count() >= TRANSITIVE_LIMIT_PER_EFFECT_AND_PROVENANCE
        && !transitive_key_order(
            group.next_back().expect("nonempty capped witness group"),
            item,
            provenance,
        )
        .is_gt()
    {
        return Some(uncertain.insert("analyser_limit:witness_budget_exhausted".into()));
    }
    None
}

/// Derives conservative state transitions and transitive effects.
///
/// # Errors
///
/// Returns an error only for canonical serialization/finding construction.
#[allow(clippy::too_many_lines)]
pub fn analyze_state_effects(
    psm: &ProgramSemanticModel,
    semantic: &SemanticAnalysisEvaluation,
    state_contracts: &ResolvedStateContracts,
    function_contracts: &ResolvedFunctionContracts,
    standard_edition: &str,
) -> Result<StateEffectAnalysisEvaluation, StateEffectAnalysisError> {
    let catalog =
        OperationSummaryCatalog::from_json_str(crate::standard::installed_operation_summaries())
            .map_err(StateEffectAnalysisError::OperationSummary)?;
    analyze_state_effects_with_summaries(
        psm,
        semantic,
        state_contracts,
        function_contracts,
        standard_edition,
        &catalog,
        &BTreeMap::new(),
    )
}

/// Derives state/effect facts with explicit exact-site dependency summary inputs.
///
/// Unspecified sites retain unknown context. Bound possibilities never become
/// positive witnesses; a negative claim can exclude only effects outside a
/// sufficient bound. Unsupported source facts and implicit Drop remain opaque.
///
/// # Errors
/// Returns an error for malformed instantiation sites or analysis construction.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub fn analyze_state_effects_with_summaries(
    psm: &ProgramSemanticModel,
    semantic: &SemanticAnalysisEvaluation,
    state_contracts: &ResolvedStateContracts,
    function_contracts: &ResolvedFunctionContracts,
    standard_edition: &str,
    catalog: &OperationSummaryCatalog,
    instantiations: &BTreeMap<String, OperationSummaryInstantiation>,
) -> Result<StateEffectAnalysisEvaluation, StateEffectAnalysisError> {
    analyze_state_effects_with_summaries_core(
        psm,
        semantic,
        state_contracts,
        function_contracts,
        standard_edition,
        catalog,
        instantiations,
        |symbols, execution_provenance| {
            let mut effect_work = direct_effects(psm, symbols, catalog, instantiations);
            let iterations = close_effects(
                &effect_edges(psm.calls()),
                execution_provenance,
                &mut effect_work,
            );
            Ok((effect_work, iterations))
        },
    )
}

/// Replays exact owner-local seeds and closure rounds with current final assembly.
///
/// Validation retains the cold evaluator's ordering. New global rounds execute
/// existing closure propagation; graph changes require full reconstruction.
///
/// # Errors
/// Returns the same errors as [`analyze_state_effects_with_summaries`].
#[allow(clippy::too_many_arguments)]
pub fn analyze_state_effects_with_summaries_prepared(
    psm: &ProgramSemanticModel,
    semantic: &SemanticAnalysisEvaluation,
    state_contracts: &ResolvedStateContracts,
    function_contracts: &ResolvedFunctionContracts,
    standard_edition: &str,
    catalog: &OperationSummaryCatalog,
    instantiations: &BTreeMap<String, OperationSummaryInstantiation>,
    previous: Option<&StateEffectPreparation>,
) -> Result<
    (
        StateEffectAnalysisEvaluation,
        StateEffectPreparation,
        StateEffectPreparationWork,
    ),
    StateEffectAnalysisError,
> {
    analyze_state_effects_with_summaries_prepared_with_retention(
        psm,
        semantic,
        state_contracts,
        function_contracts,
        standard_edition,
        catalog,
        instantiations,
        previous,
        PreparationRetention::default(),
    )
}

/// Performs prepared evaluation within explicit operational retention limits.
///
/// # Errors
/// Returns the same errors as [`analyze_state_effects_with_summaries`].
///
/// # Panics
/// Panics only if successful internal analysis omits its owner derivation.
#[allow(clippy::too_many_arguments)]
pub fn analyze_state_effects_with_summaries_prepared_with_retention(
    psm: &ProgramSemanticModel,
    semantic: &SemanticAnalysisEvaluation,
    state_contracts: &ResolvedStateContracts,
    function_contracts: &ResolvedFunctionContracts,
    standard_edition: &str,
    catalog: &OperationSummaryCatalog,
    instantiations: &BTreeMap<String, OperationSummaryInstantiation>,
    previous: Option<&StateEffectPreparation>,
    retention: PreparationRetention,
) -> Result<
    (
        StateEffectAnalysisEvaluation,
        StateEffectPreparation,
        StateEffectPreparationWork,
    ),
    StateEffectAnalysisError,
> {
    let mut prepared = None;
    let evaluation = analyze_state_effects_with_summaries_core(
        psm,
        semantic,
        state_contracts,
        function_contracts,
        standard_edition,
        catalog,
        instantiations,
        |symbols, execution_provenance| {
            let (effect_work, iterations, preparation, work) = prepare_effect_work(
                psm,
                symbols,
                execution_provenance,
                catalog,
                instantiations,
                previous,
                retention,
            )?;
            prepared = Some((preparation, work));
            Ok((effect_work, iterations))
        },
    )?;
    let (preparation, mut work) = prepared.expect("validated owner derivation executed");
    work.final_summaries_rebuilt = evaluation.model().summaries().len();
    Ok((evaluation, preparation, work))
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn analyze_state_effects_with_summaries_core(
    psm: &ProgramSemanticModel,
    semantic: &SemanticAnalysisEvaluation,
    state_contracts: &ResolvedStateContracts,
    function_contracts: &ResolvedFunctionContracts,
    standard_edition: &str,
    catalog: &OperationSummaryCatalog,
    instantiations: &BTreeMap<String, OperationSummaryInstantiation>,
    effect_deriver: impl FnOnce(
        &BTreeMap<&str, &ExecutableSymbol>,
        &BTreeMap<String, ExecutionProvenance>,
    ) -> Result<
        (BTreeMap<String, EffectWork>, usize),
        StateEffectAnalysisError,
    >,
) -> Result<StateEffectAnalysisEvaluation, StateEffectAnalysisError> {
    validate_summary_authority(catalog)?;
    let sites = psm
        .calls()
        .iter()
        .filter(|call| call.state() == CallResolutionState::External)
        .flat_map(ProgramCall::evidence)
        .map(CallSiteEvidence::operation_site_id)
        .collect::<BTreeSet<_>>();
    if let Some(site) = instantiations
        .keys()
        .find(|site| !sites.contains(site.as_str()))
    {
        return Err(StateEffectAnalysisError::InvalidSummarySite(site.clone()));
    }
    for (site, input) in instantiations {
        validate_summary_context(psm.program_context(), input)?;
        let is_toolchain_operation = psm.calls().iter().any(|call| {
            call.external_target().is_some_and(|operation| {
                operation.starts_with("std::")
                    || operation.starts_with("core::")
                    || operation.starts_with("alloc::")
            }) && call
                .evidence()
                .iter()
                .any(|evidence| evidence.operation_site_id() == site)
        });
        if is_toolchain_operation
            && let (
                crate::program_semantics::ContextKnowledge::Known(actual),
                crate::program_semantics::ContextKnowledge::Known(supplied),
            ) = (
                psm.program_context().toolchain_identity(),
                &input.context.version,
            )
            && actual != supplied
        {
            return Err(StateEffectAnalysisError::InvalidSummaryContext(
                "actual toolchain conflicts with dependency summary".into(),
            ));
        }
    }
    validate_psm_primitive_premises(psm, instantiations)?;
    let symbols = psm
        .symbols()
        .iter()
        .map(|item| (item.id(), item))
        .collect::<BTreeMap<_, _>>();
    let types = psm
        .types()
        .iter()
        .map(|item| (item.id(), item))
        .collect::<BTreeMap<_, _>>();
    let owner_states = owner_state_types(psm, state_contracts);
    validate_function_state_references(function_contracts, state_contracts)?;
    let execution_provenance = symbols
        .iter()
        .map(|(id, symbol)| ((*id).to_owned(), symbol.execution_provenance()))
        .collect::<BTreeMap<_, _>>();
    let (mut effect_work, effect_iterations) = effect_deriver(&symbols, &execution_provenance)?;
    let mut violations =
        state_call_violations(psm, function_contracts, &owner_states, &symbols, &types);
    let mut summaries = Vec::new();
    for symbol in psm.symbols() {
        let contract = function_contracts.get(symbol.id());
        let state_type = owner_states.get(symbol.id()).copied();
        let input = state_type.map(|state_type| initial_classification(contract, state_type));
        let output = state_type.map(|state_type| {
            infer_output_state(
                psm,
                symbol,
                contract,
                state_type,
                function_contracts,
                &types,
            )
        });
        if let (Some(contract), Some(output)) = (contract, output.as_ref()) {
            violations.extend(postcondition_violations(
                symbol.id(),
                (symbol.source_path(), 1, 1),
                contract,
                output,
            ));
        }
        let work = effect_work
            .remove(symbol.id())
            .unwrap_or_else(empty_effect_work);
        if let Some(contract) = contract
            && let Some(policy) = contract.effects()
        {
            violations.extend(effect_policy_violations(
                symbol.id(),
                symbol.source_path(),
                policy.allowed(),
                &work,
            ));
        }
        let state_postconditions =
            if contract.is_some_and(|value| !value.state_ensures().is_empty()) {
                if violations.iter().any(|item| {
                    item.symbol == symbol.id()
                        && item.kind == StateEffectViolationKind::StatePostcondition
                }) {
                    StateEffectCoverage::Partial
                } else if matches!(output, Some(TypestateClassification::Unknown)) {
                    StateEffectCoverage::Unknown
                } else if output
                    .as_ref()
                    .is_some_and(|value| matches!(value, TypestateClassification::Exact { .. }))
                {
                    StateEffectCoverage::Proven
                } else {
                    StateEffectCoverage::Partial
                }
            } else if state_type.is_some() {
                StateEffectCoverage::Unknown
            } else {
                StateEffectCoverage::Unsupported
            };
        let state_preconditions =
            if contract.is_some_and(|value| !value.state_requires().is_empty()) {
                StateEffectCoverage::Proven
            } else if state_type.is_some() {
                StateEffectCoverage::Unknown
            } else {
                StateEffectCoverage::Unsupported
            };
        summaries.push(StateEffectSummary {
            stateful: state_type.is_some(),
            input_receiver_state: input,
            output_receiver_state: output,
            state_preconditions,
            state_postconditions,
            ..effect_summary(
                symbol.id(),
                work,
                contract.and_then(FunctionContract::effects).is_some(),
            )
        });
    }
    let native_operation_effects = native_filesystem::native_operation_effects(psm)?;
    let effect_iterations = effect_iterations.max(append_native_effects(
        psm,
        &native_operation_effects,
        function_contracts,
        state_contracts,
        &mut violations,
        &mut summaries,
    )?);
    summaries.sort_by(|left, right| left.symbol.cmp(&right.symbol));
    let fields = field_projection_index(psm, &symbols, FIELD_PROJECTION_SCRATCH_BYTES);
    for summary in &mut summaries {
        [summary.field_reads, summary.field_writes] =
            symbol_fields(psm, &summary.symbol, fields.as_ref());
        summary.stateful |= !summary.field_reads.is_empty() || !summary.field_writes.is_empty();
    }
    violations.sort();
    violations.dedup();
    let state_findings = violations
        .iter()
        .filter(|item| item.rule_id == PROGRAM_STATE_RULE_ID)
        .map(|item| {
            finding(
                item,
                standard_edition,
                function_contracts
                    .get(&item.symbol)
                    .and_then(|c| c.native_subject.as_ref()),
            )
        })
        .collect::<Result<Vec<_>, _>>()?;
    let effect_findings = violations
        .iter()
        .filter(|item| item.rule_id == PROGRAM_EFFECT_RULE_ID)
        .map(|item| {
            let subject = function_contracts
                .get(&item.symbol)
                .and_then(|contract| contract.native_subject.as_ref());
            finding(item, standard_edition, subject)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let direct_effect_counts = effect_counts(
        summaries
            .iter()
            .flat_map(|item| item.direct_effects.iter().copied()),
    );
    let transitive_effect_counts = effect_counts(
        summaries
            .iter()
            .flat_map(|item| item.transitive_effects.iter().copied()),
    );
    let direct_capability_counts = capability_counts(
        summaries
            .iter()
            .flat_map(|item| item.direct_capabilities.iter().copied()),
    );
    let transitive_capability_counts = capability_counts(
        summaries
            .iter()
            .flat_map(|item| item.transitive_capabilities.iter().copied()),
    );
    let coverage = coverage(
        &summaries,
        state_contracts,
        function_contracts,
        &violations,
        effect_iterations,
    );
    let model = StateEffectAnalysisModel {
        digest_memo: crate::program_semantics::ModelDigestMemo::default(),
        schema: STATE_EFFECT_ANALYSIS_SCHEMA.into(),
        schema_version: STATE_EFFECT_ANALYSIS_SCHEMA_VERSION,
        semantic_version: if summaries
            .iter()
            .any(StateEffectSummary::has_unresolved_write)
        {
            "5.4.1"
        } else if psm.native_graphs().into_iter().flatten().any(|graph| {
            graph
                .state_accesses
                .iter()
                .any(|a| a.receiver_stores.is_some())
        }) {
            "5.4.0"
        } else if psm.native_graphs().into_iter().flatten().any(|graph| {
            graph.symbols.iter().any(|symbol| symbol.effect_free_body)
                || graph
                    .effect_calls()
                    .any(crate::program_semantics::native_graph::NativeGraphCall::transfers_boolean)
        }) {
            NATIVE_SCALAR_EFFECT_VERSION
        } else if psm
            .native_graphs()
            .into_iter()
            .flatten()
            .any(|graph| !graph.state_accesses.is_empty())
            || function_contracts
                .contracts()
                .any(|contract| contract.native_subject.is_some() && contract.effects().is_some())
        {
            NATIVE_FIELD_EFFECT_VERSION
        } else {
            STATE_EFFECT_ANALYSIS_VERSION
        }
        .into(),
        project_id: psm.project_id().map(str::to_owned),
        psm_digest: psm.digest()?,
        semantic_analysis_digest: semantic.model().digest()?,
        state_contract_digest: state_contracts.digest().into(),
        function_contract_digest: function_contracts.digest().into(),
        operation_summary_catalog_digest: catalog.digest().into(),
        effect_catalog: effect_catalog(),
        summaries,
        native_operation_effects,
        violations,
        direct_effect_counts,
        transitive_effect_counts,
        direct_capability_counts,
        transitive_capability_counts,
        coverage,
        unsupported_semantics: UNSUPPORTED_SEMANTICS
            .iter()
            .map(|value| (*value).into())
            .collect(),
    };
    Ok(StateEffectAnalysisEvaluation {
        model,
        state_findings,
        effect_findings,
    })
}

fn effect_summary(symbol: &str, work: EffectWork, has_policy: bool) -> StateEffectSummary {
    let effects = if has_policy && work.uncertain.is_empty() {
        StateEffectCoverage::Proven
    } else if !work.direct.is_empty() || !work.transitive.is_empty() {
        StateEffectCoverage::Partial
    } else if work.uncertain.is_empty() {
        StateEffectCoverage::Unknown
    } else {
        StateEffectCoverage::Unsupported
    };
    StateEffectSummary {
        symbol: symbol.into(),
        stateful: false,
        input_receiver_state: None,
        output_receiver_state: None,
        field_reads: Vec::new(),
        field_writes: Vec::new(),
        direct_effects: work.direct.iter().copied().collect(),
        transitive_effects: work.transitive.iter().copied().collect(),
        direct_capabilities: effect_capabilities(work.direct.iter().copied()),
        transitive_capabilities: effect_capabilities(work.transitive.iter().copied()),
        effect_evidence: work
            .evidence
            .values()
            .flat_map(|witnesses| witnesses.values())
            .map(|evidence| evidence.as_ref().clone())
            .collect(),
        operation_classifications: work.operations.into_iter().collect(),
        operation_summaries: work.operation_summaries.into_values().collect(),
        state_preconditions: StateEffectCoverage::Unsupported,
        state_postconditions: StateEffectCoverage::Unsupported,
        effects,
        uncertainty: work.uncertain.into_values().collect(),
    }
}

/// The native graphs have disjoint symbol identities and no cross-language
/// edges. Use the same closure and evidence budgets as ordinary PSM calls.
fn state_access_effect(receiver: bool, write: bool) -> FunctionEffect {
    match (receiver, write) {
        (true, true) => FunctionEffect::ReceiverStateWrite,
        (true, false) => FunctionEffect::ReceiverStateRead,
        (false, true) => FunctionEffect::OwnedStateWrite,
        (false, false) => FunctionEffect::OwnedStateRead,
    }
}

fn native_state_exits<'a>(
    graph: &'a crate::program_semantics::native_graph::NativeLanguageGraph,
    symbols: &BTreeMap<&str, &crate::program_semantics::native_graph::NativeGraphSymbol>,
    work: &mut BTreeMap<String, EffectWork>,
) -> Result<BTreeMap<&'a str, BTreeMap<String, SemanticDomain>>, StateEffectAnalysisError> {
    let mut ordinals = BTreeMap::new();
    let mut exits = BTreeMap::<&str, BTreeMap<String, SemanticDomain>>::new();
    for access in &graph.state_accesses {
        if let Some(value) = access.exit_bool {
            exits.entry(&access.symbol).or_default().insert(
                access.field.clone(),
                SemanticDomain::boolean(crate::semantic_analysis::NATIVE_BOOL, [value]),
            );
        }
        let symbol = symbols
            .get(access.symbol.as_str())
            .ok_or_else(|| StateEffectAnalysisError::InvalidSummarySite(access.symbol.clone()))?;
        let site = &access.site;
        for (observed, effect, operation) in [
            (
                access.read,
                state_access_effect(access.receiver, false),
                "psm.state_read",
            ),
            (
                access.write,
                state_access_effect(access.receiver, true),
                "psm.state_mutation",
            ),
            (
                access.receiver_stores.is_some(),
                FunctionEffect::MayPanic,
                "go.receiver_dereference",
            ),
        ] {
            if !observed {
                continue;
            }
            let key = (
                &graph.language,
                &symbol.package,
                &site.path,
                &symbol.receiver_type,
                &symbol.name,
                &access.field,
                effect,
            );
            let ordinal = ordinals.entry(key).or_insert(0usize);
            let identity = serde_json::to_vec(&(key, *ordinal))?;
            *ordinal += 1;
            let site_id = format!(
                "native_operation_site:v1:sha256:{:x}",
                Sha256::digest(identity)
            );
            add_effect(
                work,
                &access.symbol,
                graph.execution_provenance(symbol),
                effect,
                operation,
                &site_id,
                "program_semantics.state_observation",
                &site.path,
                u32::try_from(site.start_line)
                    .map_err(|_| StateEffectAnalysisError::InvalidSummarySite(site_id.clone()))?,
                u32::try_from(site.start_byte_column)
                    .map_err(|_| StateEffectAnalysisError::InvalidSummarySite(site_id.clone()))?,
            );
        }
    }
    Ok(exits)
}

// The admitted forwarding witness covers the complete body (ordinary call,
// unchanged or negated Boolean, return). Only the local bound is closed here. The shared
// effect closure propagates the callee's effects and uncertainty.
fn native_bounded_bodies(
    graph: &crate::program_semantics::native_graph::NativeLanguageGraph,
) -> BTreeSet<&str> {
    let mut wrappers = graph
        .effect_calls()
        .filter(|call| call.transfers_boolean() && call.callee.is_some())
        .map(|call| call.caller.as_str())
        .collect::<BTreeSet<_>>();
    for call in graph
        .effect_calls()
        .filter(|call| !call.transfers_boolean())
    {
        wrappers.remove(call.caller.as_str());
    }
    for access in &graph.state_accesses {
        wrappers.remove(access.symbol.as_str());
    }
    for component in graph
        .call_topology
        .strongly_connected_components()
        .iter()
        .filter(|component| component.is_recursive())
    {
        for symbol in component.symbols() {
            wrappers.remove(symbol.as_str());
        }
    }
    // The compiler counted the entire body and admission reconciled all
    // stores. The first dereference also contributes a possible panic.
    wrappers.extend(graph.receiver_store_bodies());
    wrappers
}

fn append_native_effects(
    psm: &ProgramSemanticModel,
    operations: &[native_filesystem::NativeOperationEffect],
    contracts: &ResolvedFunctionContracts,
    state_contracts: &ResolvedStateContracts,
    violations: &mut Vec<StateEffectViolation>,
    summaries: &mut Vec<StateEffectSummary>,
) -> Result<usize, StateEffectAnalysisError> {
    let by_call = operations
        .iter()
        .map(|row| (row.call.as_str(), row))
        .collect::<BTreeMap<_, _>>();
    let mut rounds = 0;
    for graph in psm.native_graphs().into_iter().flatten() {
        let mut work = BTreeMap::new();
        let mut provenance = BTreeMap::new();
        let mut edges = BTreeSet::new();
        let bounded = native_bounded_bodies(graph);
        for symbol in &graph.symbols {
            let mut seed = empty_effect_work();
            if !symbol.effect_free_body && !bounded.contains(symbol.id.as_str()) {
                seed.uncertain.insert_borrowed(NATIVE_EFFECT_UPPER_BOUND);
            }
            work.insert(symbol.id.clone(), seed);
            provenance.insert(symbol.id.clone(), graph.execution_provenance(symbol));
        }
        let symbols = graph
            .symbols
            .iter()
            .map(|symbol| (symbol.id.as_str(), symbol))
            .collect::<BTreeMap<_, _>>();
        let exits = native_state_exits(graph, &symbols, &mut work)?;
        for call in graph.effect_calls() {
            if let Some(callee) = &call.callee {
                edges.insert((call.caller.clone(), callee.clone()));
                continue;
            }
            let Some(operation) = by_call.get(call.id.as_str()) else {
                if let Some(seed) = work.get_mut(&call.caller) {
                    seed.uncertain
                        .insert(format!("opaque_call:{}", call.resolution));
                }
                continue;
            };
            let site = &call.site;
            let source = format!("operation_summary:{}", operation.catalog_digest);
            for &effect in &operation.effects {
                add_effect(
                    &mut work,
                    &call.caller,
                    provenance[&call.caller],
                    effect,
                    &operation.summary_id,
                    &operation.operation_site_id,
                    &source,
                    &site.path,
                    u32::try_from(site.start_line).map_err(|_| {
                        StateEffectAnalysisError::InvalidSummarySite(call.id.clone())
                    })?,
                    u32::try_from(site.start_byte_column).map_err(|_| {
                        StateEffectAnalysisError::InvalidSummarySite(call.id.clone())
                    })?,
                );
            }
        }
        for seed in work.values_mut() {
            seed.transitive.clone_from(&seed.direct);
        }
        rounds = rounds.max(close_effects(&edges, &provenance, &mut work));
        for (id, work) in work {
            let policy = contracts.get(&id).and_then(FunctionContract::effects);
            if let Some(policy) = policy {
                let symbol = symbols
                    .get(id.as_str())
                    .ok_or_else(|| StateEffectAnalysisError::InvalidSummarySite(id.clone()))?;
                violations.extend(effect_policy_violations(
                    &id,
                    &symbol.declaration.path,
                    policy.allowed(),
                    &work,
                ));
            }
            let mut summary = effect_summary(&id, work, policy.is_some());
            if graph.language == "go" {
                let symbol = symbols
                    .get(id.as_str())
                    .ok_or_else(|| StateEffectAnalysisError::InvalidSummarySite(id.clone()))?;
                apply_receiver_state(
                    symbol,
                    state_contracts,
                    contracts.get(&id),
                    exits.get(id.as_str()),
                    &mut summary,
                    violations,
                )?;
            }
            summaries.push(summary);
        }
    }
    Ok(rounds)
}

fn empty_effect_work() -> EffectWork {
    EffectWork {
        direct: BTreeSet::new(),
        transitive: BTreeSet::new(),
        evidence: Arc::new(BTreeMap::new()),
        operations: BTreeSet::new(),
        operation_summaries: BTreeMap::new(),
        uncertain: EffectUncertainty::default(),
    }
}

fn instantiate_operation_summary(
    psm: &ProgramSemanticModel,
    catalog: &OperationSummaryCatalog,
    operation: &str,
    site: &str,
    instantiations: &BTreeMap<String, OperationSummaryInstantiation>,
) -> OperationSummaryEvidence {
    if let Some(input) = instantiations.get(site) {
        return OperationSummaryEvidence {
            operation_site_id: site.into(),
            operation: operation.into(),
            context: input.context.clone(),
            observation_refs: input.context_observation_refs.clone(),
            outcome: catalog.resolve(
                operation,
                &input.context,
                &input.premises,
                input.acceptance.as_ref(),
            ),
        };
    }
    let context = psm.program_context();
    let summary_context = SummaryContext {
        // Neither authored toolchain intent nor a package name identifies the
        // exact dependency source. Missing source observation stays unknown.
        source_digest: crate::program_semantics::ContextKnowledge::Unknown,
        version: if operation.starts_with("std::")
            || operation.starts_with("core::")
            || operation.starts_with("alloc::")
        {
            context.toolchain_identity().clone()
        } else {
            crate::program_semantics::ContextKnowledge::Unknown
        },
        target: context.target_platform().clone(),
        // Repository package features do not establish dependency features.
        features: crate::program_semantics::ContextKnowledge::Unknown,
        type_bindings: crate::program_semantics::ContextKnowledge::Unknown,
    };
    let outcome = catalog.resolve(operation, &summary_context, &BTreeMap::new(), None);
    OperationSummaryEvidence {
        operation_site_id: site.into(),
        operation: operation.into(),
        context: summary_context,
        observation_refs: Vec::new(),
        outcome,
    }
}

fn validate_summary_authority(
    catalog: &OperationSummaryCatalog,
) -> Result<(), StateEffectAnalysisError> {
    let installed =
        OperationSummaryCatalog::from_json_str(crate::standard::installed_operation_summaries())
            .map_err(StateEffectAnalysisError::OperationSummary)?;
    let retained = installed
        .summaries()
        .iter()
        .all(|summary| catalog.summaries().contains(summary));
    let additions_assumed = catalog.summaries().iter().all(|summary| {
        installed.summaries().contains(summary)
            || (summary.authority_class == SummaryAuthorityClass::Assumed
                && summary.observed_effects.is_empty())
    });
    if !retained
        || !additions_assumed
        || catalog.id() != installed.id()
        || catalog.producer_version() != installed.producer_version()
    {
        return Err(StateEffectAnalysisError::UnacceptedSummaryAuthority);
    }
    Ok(())
}

fn validate_summary_context(
    context: &crate::program_semantics::ProgramContext,
    input: &OperationSummaryInstantiation,
) -> Result<(), StateEffectAnalysisError> {
    use crate::program_semantics::ContextKnowledge;
    let stable_text = |value: &str| {
        !value.is_empty() && value.trim() == value && !value.chars().any(char::is_control)
    };
    if let ContextKnowledge::Known(digest) = &input.context.source_digest
        && !digest.strip_prefix("sha256:").is_some_and(|suffix| {
            suffix.len() == 64
                && suffix
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
    {
        return Err(StateEffectAnalysisError::InvalidSummaryContext(
            "actual source digest must be a canonical SHA-256 identity".into(),
        ));
    }
    for (field, knowledge) in [
        ("version", &input.context.version),
        ("target", &input.context.target),
    ] {
        if let ContextKnowledge::Known(value) = knowledge
            && !stable_text(value)
        {
            return Err(StateEffectAnalysisError::InvalidSummaryContext(format!(
                "actual {field} must be a nonempty stable identity"
            )));
        }
    }
    for (field, knowledge) in [
        ("features", &input.context.features),
        ("type bindings", &input.context.type_bindings),
    ] {
        if let ContextKnowledge::Known(values) = knowledge
            && (values.iter().any(|value| !stable_text(value))
                || values.windows(2).any(|pair| pair[0] >= pair[1]))
        {
            return Err(StateEffectAnalysisError::InvalidSummaryContext(format!(
                "actual {field} must be a canonical set of stable identities"
            )));
        }
    }
    if input.context_observation_refs.is_empty()
        || input
            .context_observation_refs
            .iter()
            .any(|reference| crate::proof::EvidenceReference::new(reference).is_err())
        || input
            .context_observation_refs
            .windows(2)
            .any(|pair| pair[0] >= pair[1])
    {
        return Err(StateEffectAnalysisError::InvalidSummaryContext(
            "actual context requires canonical observation references".into(),
        ));
    }
    if let (ContextKnowledge::Known(actual), ContextKnowledge::Known(supplied)) =
        (context.target_platform(), &input.context.target)
        && actual != supplied
    {
        return Err(StateEffectAnalysisError::InvalidSummaryContext(
            "actual target conflicts with PSM".into(),
        ));
    }
    Ok(())
}

fn validate_psm_primitive_premises(
    psm: &ProgramSemanticModel,
    instantiations: &BTreeMap<String, OperationSummaryInstantiation>,
) -> Result<(), StateEffectAnalysisError> {
    let reserved = "psm_primitive_drop:";
    if !instantiations.values().any(|input| {
        input.premises.values().any(|premise| {
            premise
                .refs
                .iter()
                .any(|reference| reference.starts_with(reserved))
        })
    }) {
        return Ok(());
    }
    let current_prefix = format!("psm_primitive_drop:v1:{}:", psm.digest()?);
    let unit_types = psm
        .types()
        .iter()
        .filter(|item| {
            matches!(
                item.semantic(),
                crate::program_semantics::SemanticType::Unit
            )
        })
        .map(ProgramType::id)
        .collect::<BTreeSet<_>>();
    for input in instantiations.values() {
        for premise in input.premises.values() {
            for reference in premise
                .refs
                .iter()
                .filter(|reference| reference.starts_with(reserved))
            {
                let empty_bound = matches!(&premise.bound, SummaryEffectBound::Known(effects) if effects.is_empty());
                let current_unit = reference
                    .strip_prefix(current_prefix.as_str())
                    .is_some_and(|type_id| unit_types.contains(type_id));
                if !empty_bound || !current_unit {
                    return Err(StateEffectAnalysisError::InvalidSummaryContext(
                        "primitive destructor premise requires the current PSM, a syntactic unit type, and an empty known bound".into(),
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Bounds destructor execution only for the PSM's syntactic unit type.
///
/// Named primitive shapes remain unknown because normalization does not prove
/// absence of shadowing. An empty library Drop wrapper is never evidence about
/// a caller's destructor.
///
/// # Panics
/// Panics only if the fixed PSM representation cannot serialize.
#[must_use]
pub fn primitive_destructor_premise(psm: &ProgramSemanticModel, type_id: &str) -> SummaryPremise {
    let known = psm.types().iter().any(|item| {
        item.id() == type_id
            && matches!(
                item.semantic(),
                crate::program_semantics::SemanticType::Unit
            )
    });
    SummaryPremise {
        bound: if known {
            SummaryEffectBound::Known(Vec::new())
        } else {
            SummaryEffectBound::Unknown
        },
        refs: if known {
            vec![format!(
                "psm_primitive_drop:v1:{}:{type_id}",
                psm.digest().expect("PSM serializes")
            )]
        } else {
            Vec::new()
        },
    }
}

/// Retains an unknown callback bound until complete expansion authority exists.
///
/// PSM does not retain arbitrary function or ancestor attributes. A callback
/// with an empty source body can acquire effects through attribute expansion,
/// so its source structure alone cannot establish a complete upper bound.
#[must_use]
pub fn local_callback_premise(_psm: &ProgramSemanticModel, _symbol_id: &str) -> SummaryPremise {
    SummaryPremise {
        bound: SummaryEffectBound::Unknown,
        refs: Vec::new(),
    }
}

#[allow(clippy::too_many_lines)]
fn direct_effects(
    psm: &ProgramSemanticModel,
    symbols: &BTreeMap<&str, &ExecutableSymbol>,
    catalog: &OperationSummaryCatalog,
    instantiations: &BTreeMap<String, OperationSummaryInstantiation>,
) -> BTreeMap<String, EffectWork> {
    direct_effects_selected(psm, symbols, catalog, instantiations, None)
}

// The native inventory establishes a drop obligation, not execution of
// its body. A move or forget may prevent the destructor from running.
fn implicit_destructor_owners(psm: &ProgramSemanticModel) -> BTreeSet<&str> {
    psm.operation_inventory()
        .iter()
        .filter(|site| site.category() == "implicit_destructor")
        .map(crate::program_semantics::SyntacticOperation::enclosing_symbol)
        .collect()
}

#[allow(clippy::too_many_lines)]
fn direct_effects_selected(
    psm: &ProgramSemanticModel,
    symbols: &BTreeMap<&str, &ExecutableSymbol>,
    catalog: &OperationSummaryCatalog,
    instantiations: &BTreeMap<String, OperationSummaryInstantiation>,
    selected: Option<&BTreeSet<String>>,
) -> BTreeMap<String, EffectWork> {
    let wanted = |id: &str| selected.is_none_or(|selected| selected.contains(id));
    let mut result = symbols
        .keys()
        .filter(|id| wanted(id))
        .map(|id| ((*id).into(), empty_effect_work()))
        .collect::<BTreeMap<_, _>>();
    for owner in implicit_destructor_owners(psm) {
        if let Some(work) = result.get_mut(owner) {
            work.uncertain.insert_borrowed("implicit_destructor");
        }
    }
    let mut site_ordinals = OperationSiteOrdinals::default();
    let mut state_reads = psm
        .state_reads()
        .iter()
        .filter(|read| wanted(read.symbol()))
        .collect::<Vec<_>>();
    state_reads.sort_by_key(|read| {
        (
            read.symbol(),
            read.provenance().path(),
            read.provenance().location().line(),
            read.provenance().location().column(),
        )
    });
    for read in state_reads {
        let effect = state_access_effect(read.place().is_receiver(), false);
        let site_id = site_ordinals.next(read.symbol(), "state_read", "psm.state_read");
        add_effect(
            &mut result,
            read.symbol(),
            symbol_execution_provenance(symbols, read.symbol()),
            effect,
            "psm.state_read",
            &site_id,
            "program_semantics.state_observation",
            read.provenance().path(),
            read.provenance().location().line(),
            read.provenance().location().column(),
        );
    }
    let mut mutations = psm
        .mutations()
        .iter()
        .filter(|mutation| wanted(mutation.symbol()))
        .collect::<Vec<_>>();
    mutations.sort_by_key(|mutation| {
        (
            mutation.symbol(),
            mutation.provenance().path(),
            mutation.provenance().location().line(),
            mutation.provenance().location().column(),
        )
    });
    for mutation in mutations {
        // A dereference need not name a field. Retain uncertainty before
        // restricting concrete state effects to known field writes.
        if matches!(
            mutation.target(),
            ProgramPlace::Dereference { .. } | ProgramPlace::Unsupported { .. }
        ) {
            result
                .entry(mutation.symbol().into())
                .or_insert_with(empty_effect_work)
                .uncertain
                .insert("alias_or_unsupported_mutation".into());
        }
        if mutation.target().field_name().is_none() {
            continue;
        }
        let effect = state_access_effect(mutation.target().is_receiver(), true);
        let site_id = site_ordinals.next(mutation.symbol(), "state_mutation", "psm.state_mutation");
        add_effect(
            &mut result,
            mutation.symbol(),
            symbol_execution_provenance(symbols, mutation.symbol()),
            effect,
            "psm.state_mutation",
            &site_id,
            "program_semantics.state_observation",
            mutation.provenance().path(),
            mutation.provenance().location().line(),
            mutation.provenance().location().column(),
        );
    }
    for symbol in symbols.values().filter(|symbol| {
        wanted(symbol.id()) && symbol.qualifiers().is_unsafe() && symbol.has_body()
    }) {
        let site_id = site_ordinals.next(
            symbol.id(),
            "unsafe_function_body",
            "rust.unsafe_function_body",
        );
        add_effect(
            &mut result,
            symbol.id(),
            symbol.execution_provenance(),
            FunctionEffect::UnsafeExecution,
            "rust.unsafe_function_body",
            &site_id,
            "program_semantics.declaration_qualifier",
            symbol.provenance().path(),
            symbol.provenance().location().line(),
            symbol.provenance().location().column(),
        );
        result
            .entry(symbol.id().into())
            .or_insert_with(empty_effect_work)
            .uncertain
            .insert("unsafe_alias_semantics".into());
    }
    for call in psm.calls().iter().filter(|call| wanted(call.caller())) {
        match call.state() {
            CallResolutionState::External => {
                let operation = call.external_target();
                for evidence in call.evidence() {
                    if let Some(operation) = operation {
                        let summary_evidence = instantiate_operation_summary(
                            psm,
                            catalog,
                            operation,
                            evidence.operation_site_id(),
                            instantiations,
                        );
                        let work = result
                            .entry(call.caller().into())
                            .or_insert_with(empty_effect_work);
                        match &summary_evidence.outcome.upper_bound {
                            SummaryEffectBound::Unknown => {
                                work.uncertain.insert(format!(
                                    "operation_summary:unknown:{}",
                                    evidence.operation_site_id()
                                ));
                            }
                            SummaryEffectBound::Known(effects) => {
                                for effect in effects {
                                    work.uncertain.insert(format!(
                                        "operation_summary:bounded:{}:{}",
                                        effect.stable_id(),
                                        evidence.operation_site_id()
                                    ));
                                }
                            }
                        }
                        work.operation_summaries
                            .insert(evidence.operation_site_id().into(), summary_evidence);
                    }
                    match operation.map(|operation| classify_operation(catalog, operation)) {
                        Some(OperationEffectClassification::Supported(effects)) => {
                            result
                                .entry(call.caller().into())
                                .or_insert_with(empty_effect_work)
                                .operations
                                .insert(operation_classification(
                                    operation,
                                    OperationClassificationState::Supported,
                                    effects.clone(),
                                    "program_semantics.external_target",
                                    "operation identity matched the canonical classifier",
                                    evidence,
                                ));
                            for effect in effects {
                                add_effect(
                                    &mut result,
                                    call.caller(),
                                    symbol_execution_provenance(symbols, call.caller()),
                                    effect,
                                    operation.expect("supported classification has identity"),
                                    evidence.operation_site_id(),
                                    "program_semantics.external_target",
                                    evidence.provenance().path(),
                                    evidence.provenance().location().line(),
                                    evidence.provenance().location().column(),
                                );
                            }
                        }
                        Some(OperationEffectClassification::NoOperationalEffect) => {
                            result
                                .entry(call.caller().into())
                                .or_insert_with(empty_effect_work)
                                .operations
                                .insert(operation_classification(
                                    operation,
                                    OperationClassificationState::NotApplicable,
                                    Vec::new(),
                                    "program_semantics.external_target",
                                    "operation is outside the modeled operational effect boundary",
                                    evidence,
                                ));
                        }
                        Some(OperationEffectClassification::Unsupported) => {
                            let work = result
                                .entry(call.caller().into())
                                .or_insert_with(empty_effect_work);
                            work.operations.insert(operation_classification(
                                operation,
                                OperationClassificationState::Unsupported,
                                vec![FunctionEffect::ExternalInteraction],
                                "program_semantics.external_target",
                                "exact external operation has no supported refined classification",
                                evidence,
                            ));
                            if !work
                                .operation_summaries
                                .get(evidence.operation_site_id())
                                .is_some_and(|record| record.outcome.is_sufficient())
                            {
                                work.uncertain.insert(format!(
                                    "unclassified_external_operation:{}",
                                    operation.expect("external call has identity")
                                ));
                            }
                            add_effect(
                                &mut result,
                                call.caller(),
                                symbol_execution_provenance(symbols, call.caller()),
                                FunctionEffect::ExternalInteraction,
                                operation.expect("external call has identity"),
                                evidence.operation_site_id(),
                                "program_semantics.external_target",
                                evidence.provenance().path(),
                                evidence.provenance().location().line(),
                                evidence.provenance().location().column(),
                            );
                        }
                        None => {
                            let work = result
                                .entry(call.caller().into())
                                .or_insert_with(empty_effect_work);
                            work.operations.insert(operation_classification(
                                None,
                                OperationClassificationState::Unresolved,
                                Vec::new(),
                                "program_semantics.call_resolution",
                                "external call lacks a stable operation identity",
                                evidence,
                            ));
                            work.uncertain
                                .insert("external_operation_identity_missing".into());
                        }
                    }
                }
            }
            CallResolutionState::DynamicDispatch
            | CallResolutionState::Unresolved
            | CallResolutionState::Unsupported
            | CallResolutionState::Invalid => {
                let work = result
                    .entry(call.caller().into())
                    .or_insert_with(empty_effect_work);
                work.uncertain
                    .insert(format!("opaque_call:{:?}", call.state()));
                for evidence in call.evidence() {
                    work.operations.insert(operation_classification(
                        None,
                        if call.state() == CallResolutionState::Unsupported {
                            OperationClassificationState::Unsupported
                        } else {
                            OperationClassificationState::Unresolved
                        },
                        Vec::new(),
                        "program_semantics.call_resolution",
                        &format!("call resolution state is {:?}", call.state()),
                        evidence,
                    ));
                }
                if call
                    .evidence()
                    .iter()
                    .any(|evidence| evidence.receiver().is_some_and(ProgramPlace::is_receiver))
                {
                    result
                        .entry(call.caller().into())
                        .or_insert_with(empty_effect_work)
                        .uncertain
                        .insert("receiver_state_invalidated_by_opaque_call".into());
                }
            }
            CallResolutionState::ResolvedStatic => {}
        }
    }
    for body in psm.bodies().iter().filter(|body| wanted(body.symbol())) {
        for site in exceptional_sites(body) {
            let site_id = site_ordinals.next(body.symbol(), "rust_structure", site.operation);
            add_effect(
                &mut result,
                body.symbol(),
                symbol_execution_provenance(symbols, body.symbol()),
                site.effect,
                site.operation,
                &site_id,
                "program_semantics.rust_structure",
                site.path,
                site.line,
                site.column,
            );
        }
    }
    for work in result.values_mut() {
        work.transitive = work.direct.clone();
    }
    result
}

#[allow(clippy::too_many_arguments)]
fn add_effect(
    result: &mut BTreeMap<String, EffectWork>,
    symbol: &str,
    execution_provenance: ExecutionProvenance,
    effect: FunctionEffect,
    operation: &str,
    operation_site_id: &str,
    classification_authority: &str,
    path: &str,
    line: u32,
    column: u32,
) {
    let work = result
        .entry(symbol.into())
        .or_insert_with(empty_effect_work);
    work.direct.insert(effect);
    insert_witness(
        &mut work.evidence,
        &mut work.uncertain,
        EffectEvidence {
            effect,
            capability: capability_for_effect(effect),
            kind: EffectEvidenceKind::Direct,
            entry_symbol: symbol.into(),
            entry_execution_provenance: execution_provenance,
            source_symbol: symbol.into(),
            source_execution_provenance: execution_provenance,
            operation: operation.into(),
            operation_site_id: operation_site_id.into(),
            classification_authority: classification_authority.into(),
            path: path.into(),
            line,
            column,
            call_chain: vec![symbol.into()],
        },
    );
}

#[derive(Default)]
struct OperationSiteOrdinals {
    next: BTreeMap<(String, String, String), usize>,
}

impl OperationSiteOrdinals {
    fn next(&mut self, symbol: &str, operation_kind: &str, operation: &str) -> String {
        let key = (
            symbol.to_owned(),
            operation_kind.to_owned(),
            operation.to_owned(),
        );
        let ordinal = self.next.entry(key).or_default();
        let identity = rust_operation_site_id(symbol, operation_kind, operation, *ordinal);
        *ordinal += 1;
        identity
    }
}

fn symbol_execution_provenance(
    symbols: &BTreeMap<&str, &ExecutableSymbol>,
    symbol: &str,
) -> ExecutionProvenance {
    symbols
        .get(symbol)
        .map_or(ExecutionProvenance::Unknown, |value| {
            value.execution_provenance()
        })
}

fn close_effects(
    edges: &BTreeSet<(String, String)>,
    execution_provenance: &BTreeMap<String, ExecutionProvenance>,
    work: &mut BTreeMap<String, EffectWork>,
) -> usize {
    let mut iterations = 0;
    loop {
        iterations += 1;
        let snapshot = effect_snapshot(work);
        let changed = close_effect_round(edges, execution_provenance, work, &snapshot, None);
        if changed.is_empty() || iterations > work.len().saturating_add(1) {
            return iterations;
        }
    }
}

fn effect_input_digest(value: &impl Serialize) -> Result<String, StateEffectAnalysisError> {
    Ok(format!(
        "sha256:{:x}",
        Sha256::digest(serde_json::to_vec(value)?)
    ))
}

fn direct_effect_charge(work: &EffectWork) -> usize {
    let records = work
        .operation_summaries
        .values()
        .map(|value| {
            serde_json::to_vec(value)
                .expect("operation evidence serializes")
                .len()
                .saturating_mul(8)
                .saturating_add(256)
        })
        .chain(work.operations.iter().map(|value| {
            serde_json::to_vec(value)
                .expect("operation classification serializes")
                .len()
                .saturating_mul(8)
                .saturating_add(256)
        }))
        .fold(0_usize, usize::saturating_add);
    records
        .saturating_add(effect_payload_charge(&work.evidence, &work.uncertain))
        .saturating_add(512)
}

fn invalidate_effect_dependents(edges: &BTreeSet<(String, String)>, dirty: &mut BTreeSet<String>) {
    let mut callers: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (caller, callee) in edges {
        callers.entry(callee).or_default().push(caller);
    }
    let mut pending = dirty.clone();
    while let Some(provider) = pending.pop_first() {
        for caller in callers.get(provider.as_str()).into_iter().flatten() {
            if dirty.insert((*caller).to_owned()) {
                pending.insert((*caller).to_owned());
            }
        }
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn prepare_effect_work(
    psm: &ProgramSemanticModel,
    symbols: &BTreeMap<&str, &ExecutableSymbol>,
    execution_provenance: &BTreeMap<String, ExecutionProvenance>,
    catalog: &OperationSummaryCatalog,
    instantiations: &BTreeMap<String, OperationSummaryInstantiation>,
    previous: Option<&StateEffectPreparation>,
    retention: PreparationRetention,
) -> Result<
    (
        BTreeMap<String, EffectWork>,
        usize,
        StateEffectPreparation,
        StateEffectPreparationWork,
    ),
    StateEffectAnalysisError,
> {
    // Direct effects consume resolved body/call/place facts and the context,
    // not the registry's aggregate type spellings or nominal declarations.
    // State classification is rebuilt separately from the current registry;
    // supplied primitive premises are validated above and bound per site.
    let binding_digest = effect_input_digest(psm.program_context())?;
    let symbol_ids = symbols
        .keys()
        .map(|id| (*id).to_owned())
        .collect::<BTreeSet<_>>();
    let edges = effect_edges(psm.calls());
    let mut work = StateEffectPreparationWork::default();
    let incomplete = psm.calls().iter().any(|call| {
        !symbol_ids.contains(call.caller())
            || call.callee().is_some_and(|id| !symbol_ids.contains(id))
    }) || psm
        .bodies()
        .iter()
        .any(|body| !symbol_ids.contains(body.symbol()))
        || psm
            .state_reads()
            .iter()
            .any(|read| !symbol_ids.contains(read.symbol()))
        || psm
            .mutations()
            .iter()
            .any(|mutation| !symbol_ids.contains(mutation.symbol()));
    if incomplete {
        work.fallback_reasons
            .push("effect_owner_dependency_incomplete".into());
    }
    if let Some(previous) = previous {
        if previous.binding_digest != binding_digest {
            work.fallback_reasons
                .push("effect_binding_environment_changed".into());
        }
        if previous.symbols != symbol_ids {
            work.fallback_reasons
                .push("effect_symbol_inventory_changed".into());
        }
        if previous.edges != edges {
            work.fallback_reasons
                .push("effect_call_topology_changed".into());
        }
    }
    let mut accounted_bytes = binding_digest.len().saturating_mul(8).saturating_add(512);
    for id in &symbol_ids {
        accounted_bytes =
            accounted_bytes.saturating_add(id.len().saturating_mul(8).saturating_add(128));
    }
    for (caller, callee) in &edges {
        accounted_bytes = accounted_bytes.saturating_add(
            (caller.len() + callee.len())
                .saturating_mul(8)
                .saturating_add(256),
        );
    }
    if accounted_bytes > retention.max_accounted_bytes {
        work.fallback_reasons.push("effect_retention_limit".into());
    }
    work.full_reevaluation_required = !work.fallback_reasons.is_empty();
    if incomplete || accounted_bytes > retention.max_accounted_bytes {
        let mut effect_work = direct_effects(psm, symbols, catalog, instantiations);
        work.rebuilt_direct_units = effect_work.len();
        let mut iterations = 0;
        loop {
            iterations += 1;
            work.rebuilt_closure_rounds += effect_work.len();
            work.rebuilt_edge_rounds += edges.len();
            work.rebuilt_scc_rounds += psm.call_topology().strongly_connected_components().len();
            let snapshot = effect_snapshot(&effect_work);
            let changed = close_effect_round(
                &edges,
                execution_provenance,
                &mut effect_work,
                &snapshot,
                (!incomplete).then_some(&symbol_ids),
            );
            if changed.is_empty() || iterations > effect_work.len().saturating_add(1) {
                return Ok((
                    effect_work,
                    iterations,
                    StateEffectPreparation::default(),
                    work,
                ));
            }
        }
    }
    let reusable = previous.filter(|_| !work.full_reevaluation_required);
    let mut reads_by_symbol: BTreeMap<&str, Vec<_>> = BTreeMap::new();
    let mut mutations_by_symbol: BTreeMap<&str, Vec<_>> = BTreeMap::new();
    let mut bodies_by_symbol: BTreeMap<&str, Vec<_>> = BTreeMap::new();
    let destructors = implicit_destructor_owners(psm);
    let mut calls_by_symbol: BTreeMap<&str, Vec<_>> = BTreeMap::new();
    let mut catalog_by_operation: BTreeMap<&str, Vec<_>> = BTreeMap::new();
    for read in psm.state_reads() {
        reads_by_symbol.entry(read.symbol()).or_default().push(read);
    }
    for mutation in psm.mutations() {
        mutations_by_symbol
            .entry(mutation.symbol())
            .or_default()
            .push(mutation);
    }
    for body in psm.bodies() {
        bodies_by_symbol
            .entry(body.symbol())
            .or_default()
            .push(body);
    }
    for call in psm.calls() {
        calls_by_symbol.entry(call.caller()).or_default().push(call);
    }
    for summary in catalog.summaries() {
        catalog_by_operation
            .entry(&summary.operation_selector)
            .or_default()
            .push(summary);
    }
    let psm_digest = psm.digest()?;
    let mut keys = BTreeMap::new();
    let mut rebuilt_direct = BTreeSet::new();
    for (id, symbol) in symbols {
        let calls = calls_by_symbol.get(id).map_or(&[][..], Vec::as_slice);
        let operations = calls
            .iter()
            .filter_map(|call| call.external_target())
            .collect::<BTreeSet<_>>();
        let relevant_catalog = operations
            .iter()
            .flat_map(|operation| {
                catalog_by_operation
                    .get(operation)
                    .into_iter()
                    .flatten()
                    .copied()
            })
            .collect::<Vec<_>>();
        let sites = calls
            .iter()
            .flat_map(|call| call.evidence())
            .map(CallSiteEvidence::operation_site_id)
            .collect::<BTreeSet<_>>();
        let inputs = sites
            .iter()
            .map(|site| (*site, instantiations.get(*site)))
            .collect::<Vec<_>>();
        let whole_psm = inputs.iter().any(|(_, input)| {
            input.is_some_and(|input| {
                input
                    .premises
                    .values()
                    .flat_map(|premise| &premise.refs)
                    .any(|reference| reference.starts_with("psm_primitive_drop:v1:"))
            })
        });
        let input_digest = effect_input_digest(&(
            symbol,
            reads_by_symbol.get(id),
            mutations_by_symbol.get(id),
            bodies_by_symbol.get(id),
            destructors.contains(*id),
            calls,
            relevant_catalog,
            catalog.id(),
            catalog.producer_version(),
            inputs,
            whole_psm.then_some(&psm_digest),
        ))?;
        if reusable
            .and_then(|previous| previous.units.get(*id))
            .is_none_or(|unit| unit.input_digest != input_digest)
        {
            rebuilt_direct.insert((*id).to_owned());
        }
        keys.insert((*id).to_owned(), input_digest);
    }
    let mut effect_work = if rebuilt_direct.is_empty() {
        BTreeMap::new()
    } else {
        direct_effects_selected(psm, symbols, catalog, instantiations, Some(&rebuilt_direct))
    };
    work.rebuilt_direct_units = rebuilt_direct.len();
    for id in symbol_ids.iter().filter(|id| !rebuilt_direct.contains(*id)) {
        let mut seed = reusable
            .and_then(|previous| previous.units.get(id))
            .expect("exact cached seed")
            .direct
            .as_ref()
            .clone();
        // Catalog content identity belongs to the current envelope even when
        // unrelated selectors leave this operation's established facts intact.
        for record in seed.operation_summaries.values_mut() {
            record.outcome.catalog_digest = catalog.digest().into();
        }
        effect_work.insert(id.clone(), seed);
        work.reused_direct_units += 1;
    }
    let mut dirty = rebuilt_direct;
    invalidate_effect_dependents(&edges, &mut dirty);
    let mut units = BTreeMap::new();
    let mut retained_rounds = 0;
    let mut retention_limited = false;
    for (id, seed) in &effect_work {
        let input_digest = keys[id].clone();
        let metadata_charge = (id.len() + input_digest.len())
            .saturating_mul(8)
            .saturating_add(512);
        let charge = metadata_charge.saturating_add(direct_effect_charge(seed));
        if accounted_bytes.saturating_add(charge) > retention.max_accounted_bytes {
            retention_limited = true;
            continue;
        }
        accounted_bytes += charge;
        let prior = reusable.and_then(|previous| previous.units.get(id));
        let direct = prior
            .filter(|unit| {
                unit.input_digest == input_digest
                    && unit
                        .direct
                        .operation_summaries
                        .values()
                        .all(|record| record.outcome.catalog_digest == catalog.digest())
            })
            .map_or_else(|| Arc::new(seed.clone()), |unit| Arc::clone(&unit.direct));
        let mut rounds = Vec::new();
        if let Some(prior) = prior.filter(|_| !dirty.contains(id)) {
            for round in &prior.rounds {
                if retained_rounds >= retention.max_round_values {
                    retention_limited = true;
                    break;
                }
                let charge = round.closure.accounted_resident_bytes().saturating_add(128);
                if accounted_bytes.saturating_add(charge) > retention.max_accounted_bytes {
                    retention_limited = true;
                    break;
                }
                accounted_bytes += charge;
                retained_rounds += 1;
                rounds.push(Arc::clone(round));
            }
        } else {
            let charge = (retained_rounds < retention.max_round_values).then(|| {
                effect_payload_charge(&seed.evidence, &seed.uncertain).saturating_add(128)
            });
            if let Some(charge) = charge.filter(|charge| {
                accounted_bytes.saturating_add(*charge) <= retention.max_accounted_bytes
            }) {
                accounted_bytes += charge;
                retained_rounds += 1;
                rounds.push(Arc::new(PreparedEffectRound {
                    closure: EffectClosure::of(seed),
                    changed: false,
                }));
            } else {
                retention_limited = true;
            }
        }
        units.insert(
            id.clone(),
            PreparedEffectUnit {
                input_digest,
                direct,
                rounds,
            },
        );
    }
    let mut iterations = 0;
    loop {
        iterations += 1;
        let snapshot = effect_snapshot(&effect_work);
        let mut changed = false;
        let mut rebuilt = BTreeSet::new();
        for (id, current) in &mut effect_work {
            if let Some(round) = units.get(id).and_then(|unit| unit.rounds.get(iterations)) {
                round.closure.apply(current);
                changed |= round.changed;
                work.reused_closure_rounds += 1;
            } else {
                rebuilt.insert(id.clone());
                work.rebuilt_closure_rounds += 1;
                if reusable.is_some() && !dirty.contains(id) {
                    work.extended_closure_rounds += 1;
                }
            }
        }
        for (caller, _) in &edges {
            if rebuilt.contains(caller) {
                work.rebuilt_edge_rounds += 1;
            } else {
                work.reused_edge_rounds += 1;
            }
        }
        let changed_callers = close_effect_round(
            &edges,
            execution_provenance,
            &mut effect_work,
            &snapshot,
            Some(&rebuilt),
        );
        changed |= !changed_callers.is_empty();
        for id in &rebuilt {
            if let Some(unit) = units.get_mut(id) {
                let current = &effect_work[id];
                let charge = (unit.rounds.len() == iterations
                    && retained_rounds < retention.max_round_values)
                    .then(|| {
                        effect_payload_charge(&current.evidence, &current.uncertain)
                            .saturating_add(128)
                    });
                if let Some(charge) = charge.filter(|charge| {
                    accounted_bytes.saturating_add(*charge) <= retention.max_accounted_bytes
                }) {
                    accounted_bytes += charge;
                    retained_rounds += 1;
                    unit.rounds.push(Arc::new(PreparedEffectRound {
                        closure: EffectClosure::of(current),
                        changed: changed_callers.contains(id),
                    }));
                } else {
                    retention_limited = true;
                }
            }
        }
        for component in psm.call_topology().strongly_connected_components() {
            if component.symbols().iter().any(|id| rebuilt.contains(id)) {
                work.rebuilt_scc_rounds += 1;
            } else {
                work.reused_scc_rounds += 1;
            }
        }
        if !changed || iterations > effect_work.len().saturating_add(1) {
            if retention_limited {
                work.fallback_reasons.push("effect_retention_limit".into());
            }
            return Ok((
                effect_work,
                iterations,
                StateEffectPreparation {
                    binding_digest,
                    symbols: symbol_ids,
                    edges,
                    units,
                    accounted_bytes,
                },
                work,
            ));
        }
    }
}

fn effect_edges(calls: &[ProgramCall]) -> BTreeSet<(String, String)> {
    calls
        .iter()
        .filter(|call| call.state() == CallResolutionState::ResolvedStatic)
        .filter_map(|call| {
            call.callee()
                .map(|callee| (call.caller().to_owned(), callee.to_owned()))
        })
        .collect()
}

fn effect_snapshot(work: &BTreeMap<String, EffectWork>) -> BTreeMap<String, EffectClosure> {
    work.iter()
        .map(|(id, work)| (id.clone(), EffectClosure::of(work)))
        .collect()
}

fn close_effect_round(
    edges: &BTreeSet<(String, String)>,
    execution_provenance: &BTreeMap<String, ExecutionProvenance>,
    work: &mut BTreeMap<String, EffectWork>,
    snapshot: &BTreeMap<String, EffectClosure>,
    selected: Option<&BTreeSet<String>>,
) -> BTreeSet<String> {
    let mut changed_callers = BTreeSet::new();
    for (caller, callee) in edges {
        if selected.is_some_and(|selected| !selected.contains(caller)) {
            continue;
        }
        let mut changed = false;
        let Some(provider_summary) = snapshot.get(callee) else {
            continue;
        };
        let consumer_summary = work.entry(caller.clone()).or_insert_with(empty_effect_work);
        for effect in &provider_summary.transitive {
            changed |= consumer_summary.transitive.insert(*effect);
            if let Some(items) = provider_summary.evidence.get(effect) {
                for item in items.values() {
                    if item.call_chain.iter().any(|symbol| symbol == caller) {
                        continue;
                    }
                    let caller_execution_provenance = execution_provenance
                        .get(caller)
                        .copied()
                        .unwrap_or(ExecutionProvenance::Unknown);
                    let provenance = combine_path_execution_provenance(
                        caller_execution_provenance,
                        item.entry_execution_provenance,
                    );
                    if selected.is_some()
                        && let Some(outcome) = transitive_witness_outcome_without_clone(
                            &consumer_summary.evidence,
                            &mut consumer_summary.uncertain,
                            item,
                            caller,
                            provenance,
                        )
                    {
                        changed |= outcome;
                        continue;
                    }
                    let mut derived = item.as_ref().clone();
                    derived.call_chain.insert(0, caller.clone());
                    derived.kind = EffectEvidenceKind::Transitive;
                    derived.entry_symbol.clone_from(caller);
                    derived.entry_execution_provenance = provenance;
                    changed |= insert_witness(
                        &mut consumer_summary.evidence,
                        &mut consumer_summary.uncertain,
                        derived,
                    );
                }
            }
        }
        if provider_summary
            .uncertain
            .iter()
            .any(|reason| !reason.starts_with("operation_summary:"))
        {
            changed |= consumer_summary
                .uncertain
                .insert_borrowed("transitive_opaque_effect");
        }
        for reason in provider_summary
            .uncertain
            .iter()
            .filter(|reason| reason.starts_with("operation_summary:"))
        {
            changed |= consumer_summary.uncertain.insert_borrowed(reason);
        }
        if changed {
            changed_callers.insert(caller.clone());
        }
    }
    changed_callers
}

const fn combine_path_execution_provenance(
    caller: ExecutionProvenance,
    callee_path: ExecutionProvenance,
) -> ExecutionProvenance {
    if matches!(caller, ExecutionProvenance::TestOnly)
        || matches!(callee_path, ExecutionProvenance::TestOnly)
    {
        ExecutionProvenance::TestOnly
    } else if matches!(caller, ExecutionProvenance::Unknown)
        || matches!(callee_path, ExecutionProvenance::Unknown)
    {
        ExecutionProvenance::Unknown
    } else {
        ExecutionProvenance::ProductionCapable
    }
}

fn owner_state_types<'a>(
    psm: &'a ProgramSemanticModel,
    contracts: &'a ResolvedStateContracts,
) -> BTreeMap<&'a str, &'a ResolvedStateType> {
    let mut result = BTreeMap::new();
    for symbol in psm.symbols() {
        let Some(owner) = symbol.owner_type() else {
            continue;
        };
        let simple = last_segment(owner);
        if let Some(nominal) = psm.nominal_types().iter().find(|item| {
            item.fortress_module() == symbol.fortress_module()
                && last_segment(item.qualified_name()) == simple
        }) && let Some(state_type) = contracts.get_type(nominal.id())
        {
            result.insert(symbol.id(), state_type);
        }
    }
    result
}

fn initial_classification(
    contract: Option<&FunctionContract>,
    state_type: &ResolvedStateType,
) -> TypestateClassification {
    let required = contract
        .into_iter()
        .flat_map(FunctionContract::state_requires)
        .filter(|item| item.target() == "self")
        .map(|item| item.state().to_owned())
        .collect::<Vec<_>>();
    if required.len() == 1 {
        TypestateClassification::Exact {
            state: required[0].clone(),
        }
    } else if required.len() > 1 {
        TypestateClassification::Possible { states: required }
    } else if state_type.states().len() == 1 {
        TypestateClassification::Exact {
            state: state_type.states()[0].id().into(),
        }
    } else {
        TypestateClassification::Possible {
            states: state_type
                .states()
                .iter()
                .map(|state| state.id().into())
                .collect(),
        }
    }
}

fn infer_output_state(
    psm: &ProgramSemanticModel,
    symbol: &ExecutableSymbol,
    contract: Option<&FunctionContract>,
    state_type: &ResolvedStateType,
    function_contracts: &ResolvedFunctionContracts,
    types: &BTreeMap<&str, &ProgramType>,
) -> TypestateClassification {
    infer_receiver_state(
        psm,
        symbol.id(),
        contract,
        state_type,
        function_contracts,
        types,
        None,
    )
}

// Source order describes a single receiver history only while no borrow
// escapes, no exit bypasses a write, and both arms agree on their stores.
fn linear_receiver_history(body: &ProgramBody, before: Option<(u32, u32)>) -> bool {
    use ProgramStatement as S;
    let statements = body.statements();
    for (index, statement) in statements.iter().enumerate() {
        let provenance = match statement {
            S::Assign { provenance, .. }
            | S::Expression { provenance, .. }
            | S::Let { provenance, .. }
            | S::Return { provenance, .. }
            | S::If { provenance, .. }
            | S::Match { provenance, .. }
            | S::WhileLet { provenance, .. }
            | S::AbruptExit { provenance, .. } => provenance,
        };
        let location = provenance.location();
        // Later escapes cannot invalidate an earlier call-site observation.
        if before.is_some_and(|limit| (location.line(), location.column()) > limit) {
            break;
        }
        let safe = match statement {
            S::Assign { value, .. } | S::Expression { value, .. } => {
                receiver_safe_expression(value)
            }
            S::Let { value, .. } => value.as_ref().is_none_or(receiver_safe_expression),
            S::Return { value, .. } => {
                index + 1 == statements.len()
                    && value.as_ref().is_none_or(|expr| {
                        matches!(expr, ProgramExpression::Binding { name } if name == "self")
                            || receiver_safe_expression(expr)
                    })
            }
            S::If {
                condition,
                then_branch,
                else_branch,
                ..
            } => {
                receiver_safe_expression(condition)
                    && then_branch.len() == else_branch.len()
                    && then_branch
                        .iter()
                        .zip(else_branch)
                        .all(|(a, b)| same_literal_store(a, b))
            }
            S::Match { .. } | S::WhileLet { .. } | S::AbruptExit { .. } => false,
        };
        if !safe {
            return false;
        }
    }
    true
}

fn same_literal_store(left: &ProgramStatement, right: &ProgramStatement) -> bool {
    let ProgramStatement::Assign {
        target: a,
        value: x,
        ..
    } = left
    else {
        return false;
    };
    let ProgramStatement::Assign {
        target: b,
        value: y,
        ..
    } = right
    else {
        return false;
    };
    a == b
        && x == y
        && matches!(
            x,
            ProgramExpression::Boolean { .. } | ProgramExpression::Integer { .. }
        )
}

fn receiver_safe_expression(expr: &ProgramExpression) -> bool {
    use ProgramExpression as E;
    match expr {
        E::Binding { name } => name != "self",
        E::MethodCall {
            receiver,
            arguments,
            ..
        } => {
            (matches!(receiver.as_ref(),E::Binding { name } if name == "self")
                || receiver_safe_expression(receiver))
                && arguments.iter().all(receiver_safe_expression)
        }
        E::Call { arguments, .. }
        | E::Construction { arguments, .. }
        | E::Tuple {
            elements: arguments,
        } => arguments.iter().all(receiver_safe_expression),
        E::Field { base, .. } => {
            matches!(base.as_ref(),E::Binding { name } if name == "self")
                || receiver_safe_expression(base)
        }
        E::Binary { left, right, .. } => {
            receiver_safe_expression(left) && receiver_safe_expression(right)
        }
        E::Unary { value, .. }
        | E::PatternTest { value, .. }
        | E::Reference {
            mutable: false,
            value,
        } => receiver_safe_expression(value),
        E::Boolean { .. } | E::Integer { .. } | E::Unit | E::Variant { .. } => true,
        E::Reference { mutable: true, .. }
        | E::Try { .. }
        | E::Exceptional { .. }
        | E::StructuralEffect { .. }
        | E::Unsupported { .. } => false,
    }
}

fn infer_receiver_state(
    psm: &ProgramSemanticModel,
    symbol_id: &str,
    contract: Option<&FunctionContract>,
    state_type: &ResolvedStateType,
    function_contracts: &ResolvedFunctionContracts,
    types: &BTreeMap<&str, &ProgramType>,
    before: Option<(u32, u32)>,
) -> TypestateClassification {
    if !psm
        .bodies()
        .iter()
        .find(|body| body.symbol() == symbol_id)
        .is_some_and(|body| linear_receiver_history(body, before))
    {
        return TypestateClassification::Unknown;
    }
    let mut possible = state_ids(&initial_classification(contract, state_type));
    let mut events = Vec::new();
    for mutation in psm
        .mutations()
        .iter()
        .filter(|item| item.symbol() == symbol_id && item.target().is_receiver())
    {
        events.push((
            mutation.provenance().location().line(),
            mutation.provenance().location().column(),
            StateEvent::Mutation(mutation),
        ));
    }
    for call in psm.calls().iter().filter(|call| call.caller() == symbol_id) {
        for evidence in call
            .evidence()
            .iter()
            .filter(|item| item.receiver().is_some_and(ProgramPlace::is_receiver))
        {
            events.push((
                evidence.provenance().location().line(),
                evidence.provenance().location().column(),
                StateEvent::Call(call),
            ));
        }
    }
    events.sort_by_key(|event| (event.0, event.1));
    let mut field_overrides = BTreeMap::<String, SemanticDomain>::new();
    for (line, column, event) in events {
        if before.is_some_and(|limit| (line, column) >= limit) {
            break;
        }
        match event {
            StateEvent::Mutation(mutation) => {
                let Some(field) = mutation.target().field_name() else {
                    return TypestateClassification::Unknown;
                };
                let Some(type_id) = mutation.target().static_type() else {
                    return TypestateClassification::Unknown;
                };
                let Some(type_fact) = types.get(type_id) else {
                    return TypestateClassification::Unknown;
                };
                if let Some(domain) = expression_domain(mutation.value(), type_fact) {
                    field_overrides.insert(field.into(), domain);
                } else {
                    return TypestateClassification::Unknown;
                }
            }
            StateEvent::Call(call) => {
                if call.state() != CallResolutionState::ResolvedStatic {
                    return TypestateClassification::Unknown;
                }
                let Some(callee) = call.callee() else {
                    return TypestateClassification::Unknown;
                };
                let Some(callee_contract) = function_contracts.get(callee) else {
                    return TypestateClassification::Unknown;
                };
                let ensured = callee_contract
                    .state_ensures()
                    .iter()
                    .filter(|item| item.target() == "self")
                    .map(|item| item.state().into())
                    .collect::<Vec<String>>();
                if ensured.is_empty() {
                    return TypestateClassification::Unknown;
                }
                possible = ensured;
                field_overrides.clear();
            }
        }
    }
    if !field_overrides.is_empty() {
        let classification = classify_fields(state_type, &field_overrides);
        if !matches!(classification, TypestateClassification::Unknown) {
            return classification;
        }
    }
    if possible.len() == 1 {
        TypestateClassification::Exact {
            state: possible[0].clone(),
        }
    } else if possible.is_empty() {
        TypestateClassification::Unclassified
    } else {
        possible.sort();
        possible.dedup();
        TypestateClassification::Possible { states: possible }
    }
}

enum StateEvent<'a> {
    Mutation(&'a ProgramMutation),
    Call(&'a ProgramCall),
}

fn state_call_violations(
    psm: &ProgramSemanticModel,
    function_contracts: &ResolvedFunctionContracts,
    owner_states: &BTreeMap<&str, &ResolvedStateType>,
    symbols: &BTreeMap<&str, &ExecutableSymbol>,
    types: &BTreeMap<&str, &ProgramType>,
) -> Vec<StateEffectViolation> {
    let mut result = Vec::new();
    for call in psm
        .calls()
        .iter()
        .filter(|call| call.state() == CallResolutionState::ResolvedStatic)
    {
        let Some(required_symbol) = call.callee() else {
            continue;
        };
        let Some(required_contract) = function_contracts.get(required_symbol) else {
            continue;
        };
        let required = required_contract
            .state_requires()
            .iter()
            .filter(|item| item.target() == "self")
            .map(|item| item.state().to_owned())
            .collect::<BTreeSet<_>>();
        if required.is_empty() {
            continue;
        }
        let Some(state_type) = owner_states.get(call.caller()).copied() else {
            continue;
        };
        for evidence in call
            .evidence()
            .iter()
            .filter(|item| item.receiver().is_some_and(ProgramPlace::is_receiver))
        {
            let Some(invoking_symbol) = symbols.get(call.caller()).copied() else {
                continue;
            };
            let invoking_contract = function_contracts.get(call.caller());
            let possible = infer_receiver_state(
                psm,
                invoking_symbol.id(),
                invoking_contract,
                state_type,
                function_contracts,
                types,
                Some((
                    evidence.provenance().location().line(),
                    evidence.provenance().location().column(),
                )),
            );
            let counter = state_ids(&possible)
                .into_iter()
                .filter(|state| !required.contains(state))
                .collect::<Vec<_>>();
            if counter.is_empty() {
                continue;
            }
            result.push(violation(
                PROGRAM_STATE_RULE_ID,
                StateEffectViolationKind::StatePrecondition,
                call.caller(),
                Some(required_symbol),
                format!("receiver state may violate `{required_symbol}` precondition"),
                counter.clone(),
                None,
                vec![format!(
                    "required={}",
                    required.iter().cloned().collect::<Vec<_>>().join(",")
                )],
                evidence.provenance().path(),
                evidence.provenance().location().line(),
                evidence.provenance().location().column(),
            ));
        }
    }
    result
}

fn validate_function_state_references(
    function_contracts: &ResolvedFunctionContracts,
    state_contracts: &ResolvedStateContracts,
) -> Result<(), StateEffectAnalysisError> {
    for contract in function_contracts.contracts() {
        for obligation in contract
            .state_requires()
            .iter()
            .chain(contract.state_ensures())
        {
            if state_contracts.get_state(obligation.state()).is_none() {
                return Err(StateEffectAnalysisError::InvalidFunctionState {
                    symbol: contract.symbol().into(),
                    target: obligation.target().into(),
                    state: obligation.state().into(),
                });
            }
        }
    }
    Ok(())
}

fn apply_receiver_state(
    symbol: &crate::program_semantics::native_graph::NativeGraphSymbol,
    states: &ResolvedStateContracts,
    contract: Option<&FunctionContract>,
    fields: Option<&BTreeMap<String, SemanticDomain>>,
    summary: &mut StateEffectSummary,
    violations: &mut Vec<StateEffectViolation>,
) -> Result<(), StateEffectAnalysisError> {
    let Some(receiver) = symbol
        .receiver_type
        .as_deref()
        .filter(|r| r.starts_with('*'))
    else {
        return Ok(());
    };
    let ty = states
        .get_type(&state_contract::go_nominal(receiver))
        .filter(|ty| ty.owner() == symbol.fortress_module);
    let obligation = contract.and_then(|c| c.state_ensures().first());
    for required in contract
        .into_iter()
        .flat_map(|c| c.state_requires().iter().chain(c.state_ensures()))
    {
        if !ty.is_some_and(|t| t.states().iter().any(|s| s.id() == required.state())) {
            return Err(StateEffectAnalysisError::InvalidFunctionState {
                symbol: symbol.id.clone(),
                target: required.target().into(),
                state: required.state().into(),
            });
        }
    }
    let Some(ty) = ty else { return Ok(()) };
    if contract.is_some_and(|c| !c.state_requires().is_empty()) {
        summary.input_receiver_state = Some(initial_classification(contract, ty));
        // This is an entry assumption. Incoming calls still need separate evidence.
        summary.state_preconditions = StateEffectCoverage::Unknown;
    }
    // A positive store on one field is insufficient for a multi-field state.
    // Missing exit facts are uncertainty, never counterexamples.
    let output = match fields {
        Some(values)
            if ty
                .states()
                .iter()
                .flat_map(ResolvedState::predicates)
                .all(|p| values.contains_key(p.field())) =>
        {
            classify_fields(ty, values)
        }
        _ => TypestateClassification::Unknown,
    };
    summary.stateful = true;
    if let (Some(contract), Some(_)) = (contract, obligation) {
        let site = &symbol.declaration;
        let line = u32::try_from(site.start_line)
            .map_err(|_| StateEffectAnalysisError::InvalidSummarySite(symbol.id.clone()))?;
        let column = u32::try_from(site.start_byte_column)
            .map_err(|_| StateEffectAnalysisError::InvalidSummarySite(symbol.id.clone()))?;
        let failures =
            postcondition_violations(&symbol.id, (&site.path, line, column), contract, &output);
        summary.state_postconditions = match output {
            TypestateClassification::Unknown => StateEffectCoverage::Unknown,
            TypestateClassification::Exact { .. } if failures.is_empty() => {
                StateEffectCoverage::Proven
            }
            _ => StateEffectCoverage::Partial,
        };
        violations.extend(failures);
    }
    summary.output_receiver_state = Some(output);
    Ok(())
}

fn postcondition_violations(
    symbol: &str,
    (path, line, column): (&str, u32, u32),
    contract: &FunctionContract,
    output: &TypestateClassification,
) -> Vec<StateEffectViolation> {
    let actual = state_ids(output);
    contract
        .state_ensures()
        .iter()
        .filter(|item| matches!(item.target(), "self" | "return"))
        .filter(|item| {
            matches!(output, TypestateClassification::Exact { state } if state != item.state())
                || matches!(output, TypestateClassification::Possible { states } if states.iter().any(|state| state != item.state()))
                || matches!(output, TypestateClassification::Unclassified)
        })
        .map(|item| {
            violation(
                PROGRAM_STATE_RULE_ID,
                StateEffectViolationKind::StatePostcondition,
                symbol,
                None,
                format!(
                    "implementation does not prove state postcondition `{}` for `{}`",
                    item.state(),
                    item.target()
                ),
                actual.clone(),
                None,
                vec![item.state().into()],
                path,
                line,
                column,
            )
        })
        .collect()
}

fn effect_policy_violations(
    symbol: &str,
    source_path: &str,
    allowed: &[FunctionEffect],
    work: &EffectWork,
) -> Vec<StateEffectViolation> {
    let allowed = allowed.iter().copied().collect::<BTreeSet<_>>();
    work.transitive
        .iter()
        .filter(|effect| !effect_policy_allows(&allowed, **effect))
        .map(|effect| {
            let evidence = work
                .evidence
                .get(effect)
                .into_iter()
                .flat_map(|items| items.values())
                .map(|item| item.call_chain.join(" -> "))
                .collect::<Vec<_>>();
            let first = work
                .evidence
                .get(effect)
                .and_then(|items| items.values().next());
            violation(
                PROGRAM_EFFECT_RULE_ID,
                StateEffectViolationKind::ForbiddenEffect,
                symbol,
                None,
                format!(
                    "supported direct/transitive effect `{}` is outside the authored policy",
                    effect_name(*effect)
                ),
                Vec::new(),
                Some(*effect),
                evidence,
                first.map_or(source_path, |item| item.path.as_str()),
                first.map_or(1, |item| item.line),
                first.map_or(1, |item| item.column),
            )
        })
        .collect()
}

fn effect_policy_allows(allowed: &BTreeSet<FunctionEffect>, effect: FunctionEffect) -> bool {
    allowed.iter().any(|policy| policy.policy_covers(effect))
}

fn classify_fields(
    state_type: &ResolvedStateType,
    fields: &BTreeMap<String, SemanticDomain>,
) -> TypestateClassification {
    let mut possible = Vec::new();
    let mut exact = Vec::new();
    let mut missing = false;
    for state in state_type.states() {
        let mut compatible = true;
        let mut contained = true;
        for predicate in state.predicates() {
            let Some(actual) = fields.get(predicate.field()) else {
                missing = true;
                contained = false;
                continue;
            };
            if actual.intersection(predicate.domain()).is_bottom() {
                compatible = false;
                break;
            }
            contained &= actual.is_subset_of(predicate.domain());
        }
        if compatible {
            possible.push(state.id().to_owned());
            if contained {
                exact.push(state.id().to_owned());
            }
        }
    }
    if exact.len() == 1 && possible.len() == 1 {
        TypestateClassification::Exact {
            state: exact.remove(0),
        }
    } else if !possible.is_empty() {
        TypestateClassification::Possible { states: possible }
    } else if missing {
        TypestateClassification::Unknown
    } else {
        TypestateClassification::Unclassified
    }
}

fn expression_domain(
    expression: &ProgramExpression,
    type_fact: &ProgramType,
) -> Option<SemanticDomain> {
    let specification = match expression {
        ProgramExpression::Boolean { value } => DomainSpecification::Boolean {
            include: vec![*value],
        },
        ProgramExpression::Integer { value } => {
            let value = value.parse::<i64>().ok()?;
            DomainSpecification::IntegerInterval {
                min: value,
                max: value,
                exclude: Vec::new(),
            }
        }
        ProgramExpression::Variant { name } if last_segment(name) == "None" => {
            DomainSpecification::OptionStates {
                include: vec!["none".into()],
                some: None,
            }
        }
        ProgramExpression::Construction { constructor, .. }
            if last_segment(constructor) == "Some" =>
        {
            DomainSpecification::OptionStates {
                include: vec!["some".into()],
                some: None,
            }
        }
        ProgramExpression::Construction { constructor, .. }
            if last_segment(constructor) == "Ok" =>
        {
            DomainSpecification::ResultStates {
                include: vec!["ok".into()],
                ok: None,
                err: None,
            }
        }
        ProgramExpression::Construction { constructor, .. }
            if last_segment(constructor) == "Err" =>
        {
            DomainSpecification::ResultStates {
                include: vec!["err".into()],
                ok: None,
                err: None,
            }
        }
        ProgramExpression::Variant { name } => DomainSpecification::EnumVariants {
            include: vec![last_segment(name).into()],
        },
        _ => return None,
    };
    resolve_domain(&specification, type_fact).ok()
}

fn state_ids(classification: &TypestateClassification) -> Vec<String> {
    match classification {
        TypestateClassification::Exact { state } => vec![state.clone()],
        TypestateClassification::Possible { states } => states.clone(),
        TypestateClassification::Unclassified | TypestateClassification::Unknown => Vec::new(),
    }
}

struct StructuralEffectSite<'a> {
    effect: FunctionEffect,
    operation: &'static str,
    path: &'a str,
    line: u32,
    column: u32,
}

fn exceptional_sites(body: &ProgramBody) -> Vec<StructuralEffectSite<'_>> {
    let mut result = Vec::new();
    collect_exceptional(body.statements(), &mut result);
    result
}

fn collect_exceptional<'a>(
    statements: &'a [ProgramStatement],
    result: &mut Vec<StructuralEffectSite<'a>>,
) {
    for statement in statements {
        match statement {
            ProgramStatement::AbruptExit { .. } => {
                // Control-transfer evidence supplies no runtime operation coverage.
            }
            ProgramStatement::Let {
                value, provenance, ..
            }
            | ProgramStatement::Return { value, provenance } => {
                if let Some(value) = value {
                    collect_expression_effects(value, provenance, result);
                }
            }
            ProgramStatement::Assign {
                value, provenance, ..
            }
            | ProgramStatement::Expression { value, provenance } => {
                collect_expression_effects(value, provenance, result);
            }
            ProgramStatement::If {
                condition,
                then_branch,
                else_branch,
                provenance,
            } => {
                collect_expression_effects(condition, provenance, result);
                collect_exceptional(then_branch, result);
                collect_exceptional(else_branch, result);
            }
            ProgramStatement::Match {
                value,
                arms,
                provenance,
            } => {
                collect_expression_effects(value, provenance, result);
                for arm in arms {
                    if let Some(guard) = arm.guard() {
                        collect_expression_effects(guard, provenance, result);
                    }
                    collect_exceptional(arm.body(), result);
                }
            }
            ProgramStatement::WhileLet {
                value,
                body,
                provenance,
                ..
            } => {
                collect_expression_effects(value, provenance, result);
                collect_exceptional(body, result);
            }
        }
    }
}

fn collect_expression_effects<'a>(
    expression: &'a ProgramExpression,
    provenance: &'a crate::program_semantics::ProgramProvenance,
    result: &mut Vec<StructuralEffectSite<'a>>,
) {
    let site = |effect, operation| StructuralEffectSite {
        effect,
        operation,
        path: provenance.path(),
        line: provenance.location().line(),
        column: provenance.location().column(),
    };
    match expression {
        ProgramExpression::StructuralEffect { operation } if operation == "rust.unsafe_block" => {
            result.push(site(FunctionEffect::UnsafeExecution, "rust.unsafe_block"));
        }
        ProgramExpression::Exceptional { operation } if operation.starts_with("rust.macro.") => {
            result.push(site(
                FunctionEffect::MayPanic,
                exceptional_operation(operation),
            ));
        }
        ProgramExpression::StructuralEffect { operation } if operation == "rust.index" => {
            result.push(site(FunctionEffect::MayPanic, "rust.index"));
        }
        ProgramExpression::Binary {
            operator,
            left,
            right,
        } => {
            collect_expression_effects(left, provenance, result);
            collect_expression_effects(right, provenance, result);
            if matches!(operator.as_str(), "/" | "%")
                && matches!(right.as_ref(), ProgramExpression::Integer { value } if integer_literal_is_zero(value))
            {
                result.push(site(
                    FunctionEffect::MayPanic,
                    if operator == "/" {
                        "rust.integer_division_zero"
                    } else {
                        "rust.integer_remainder_zero"
                    },
                ));
            }
        }
        ProgramExpression::Call { arguments, .. }
        | ProgramExpression::Construction { arguments, .. }
        | ProgramExpression::Tuple {
            elements: arguments,
        } => {
            for argument in arguments {
                collect_expression_effects(argument, provenance, result);
            }
        }
        ProgramExpression::MethodCall {
            receiver,
            arguments,
            ..
        } => {
            collect_expression_effects(receiver, provenance, result);
            for argument in arguments {
                collect_expression_effects(argument, provenance, result);
            }
        }
        ProgramExpression::Field { base, .. }
        | ProgramExpression::PatternTest { value: base, .. }
        | ProgramExpression::Unary { value: base, .. }
        | ProgramExpression::Try { value: base }
        | ProgramExpression::Reference { value: base, .. } => {
            collect_expression_effects(base, provenance, result);
        }
        ProgramExpression::Binding { .. }
        | ProgramExpression::Boolean { .. }
        | ProgramExpression::Integer { .. }
        | ProgramExpression::Unit
        | ProgramExpression::Variant { .. }
        | ProgramExpression::Exceptional { .. }
        | ProgramExpression::StructuralEffect { .. }
        | ProgramExpression::Unsupported { .. } => {}
    }
}

fn exceptional_operation(operation: &str) -> &'static str {
    match operation {
        "rust.macro.panic" => "rust.macro.panic",
        "rust.macro.unreachable" => "rust.macro.unreachable",
        "rust.macro.todo" => "rust.macro.todo",
        "rust.macro.assert" => "rust.macro.assert",
        "rust.macro.assert_eq" => "rust.macro.assert_eq",
        "rust.macro.assert_ne" => "rust.macro.assert_ne",
        "rust.macro.debug_assert" => "rust.macro.debug_assert",
        "rust.macro.debug_assert_eq" => "rust.macro.debug_assert_eq",
        "rust.macro.debug_assert_ne" => "rust.macro.debug_assert_ne",
        _ => "rust.macro.unknown_failure",
    }
}

fn integer_literal_is_zero(value: &str) -> bool {
    let digits = value
        .chars()
        .take_while(|character| character.is_ascii_digit() || *character == '_')
        .filter(|character| *character != '_')
        .collect::<String>();
    !digits.is_empty() && digits.chars().all(|character| character == '0')
}

#[allow(clippy::too_many_arguments)]
fn violation(
    rule_id: &str,
    kind: StateEffectViolationKind,
    symbol: &str,
    related: Option<&str>,
    message: String,
    counter_states: Vec<String>,
    forbidden_effect: Option<FunctionEffect>,
    evidence: Vec<String>,
    path: &str,
    line: u32,
    column: u32,
) -> StateEffectViolation {
    #[derive(Serialize)]
    struct Identity<'a> {
        rule_id: &'a str,
        kind: StateEffectViolationKind,
        symbol: &'a str,
        related: Option<&'a str>,
        message: &'a str,
        path: &'a str,
        line: u32,
        column: u32,
    }
    let material = Identity {
        rule_id,
        kind,
        symbol,
        related,
        message: &message,
        path,
        line,
        column,
    };
    StateEffectViolation {
        id: format!(
            "state_effect_violation:sha256:{:x}",
            Sha256::digest(serde_json::to_vec(&material).expect("violation identity serializes"))
        ),
        rule_id: rule_id.into(),
        kind,
        symbol: symbol.into(),
        related_symbol: related.map(str::to_owned),
        message,
        counter_states,
        forbidden_effect,
        evidence,
        path: path.into(),
        line,
        column,
    }
}

fn finding(
    violation: &StateEffectViolation,
    edition: &str,
    native_subject: Option<&(String, String)>,
) -> Result<CanonicalFinding, FindingError> {
    let remediation = if violation.rule_id == PROGRAM_STATE_RULE_ID {
        "Narrow the admitted receiver state, correct the supported transition, or align the State/Function Contract with truthful lifecycle intent."
    } else {
        "Remove the direct/transitive effect or explicitly authorize it in the owning Function Contract when that policy is truthful."
    };
    let definition =
        RuleFindingDefinition::new(&violation.rule_id, 3, FindingCategory::Source, remediation)?;
    let location = FindingLocation::at_path(&violation.path)?
        .with_span(SourceSpan::new(
            violation.line.max(1),
            violation.column.max(1),
            violation.line.max(1),
            violation.column.max(1),
        )?)
        .with_symbol(&violation.symbol)?;
    let occurrence = if let Some((owner, reference)) = native_subject
        && violation.kind == StateEffectViolationKind::StatePostcondition
    {
        let material = serde_json::to_vec(&(reference, &violation.evidence))
            .map_err(FindingError::Serialization)?;
        FindingOccurrence::new(vec![owner.clone()], location, &violation.message)?
            .with_discriminator(format!(
                "RECEIVER_POSTCONDITION:v1:sha256:{:x}",
                Sha256::digest(material)
            ))?
    } else if let (Some((owner, reference)), Some(effect)) =
        (native_subject, violation.forbidden_effect)
    {
        // The exact symbol belongs in the location. Stable identity covers
        // the governed function and effect, independent of the source view.
        let material = serde_json::to_vec(&(reference, effect.stable_id()))
            .map_err(FindingError::Serialization)?;
        FindingOccurrence::new(vec![owner.clone()], location, &violation.message)?
            .with_discriminator(format!(
                "FORBIDDEN_EFFECT:v1:sha256:{:x}",
                Sha256::digest(material)
            ))?
    } else {
        FindingOccurrence::new(Vec::new(), location, &violation.message)?
    };
    CanonicalFinding::failure(
        definition,
        occurrence,
        EvaluatorProvenance::new(
            STATE_EFFECT_ANALYZER_ID,
            if native_subject.is_some() {
                NATIVE_FIELD_EFFECT_VERSION
            } else {
                STATE_EFFECT_ANALYSIS_VERSION
            },
        )?,
        edition,
    )
}

fn coverage(
    summaries: &[StateEffectSummary],
    contracts: &ResolvedStateContracts,
    function_contracts: &ResolvedFunctionContracts,
    violations: &[StateEffectViolation],
    iterations: usize,
) -> StateEffectCoverageSummary {
    let outputs = summaries
        .iter()
        .filter_map(|item| item.output_receiver_state.as_ref());
    let mut exact = 0;
    let mut possible = 0;
    let mut unclassified = 0;
    let mut unknown = 0;
    for output in outputs {
        match output {
            TypestateClassification::Exact { .. } => exact += 1,
            TypestateClassification::Possible { .. } => possible += 1,
            TypestateClassification::Unclassified => unclassified += 1,
            TypestateClassification::Unknown => unknown += 1,
        }
    }
    StateEffectCoverageSummary {
        functions: summaries.len(),
        stateful_functions: summaries.iter().filter(|item| item.stateful).count(),
        modeled_types: contracts.types().count(),
        modeled_states: contracts.types().map(|item| item.states().len()).sum(),
        exact_states: exact,
        possible_states: possible,
        unclassified_states: unclassified,
        unknown_states: unknown,
        state_precondition_checks: violations
            .iter()
            .filter(|item| item.kind == StateEffectViolationKind::StatePrecondition)
            .count(),
        state_postcondition_checks: summaries
            .iter()
            .filter(|item| {
                !matches!(
                    item.state_postconditions,
                    StateEffectCoverage::Unsupported | StateEffectCoverage::Unknown
                )
            })
            .count(),
        // Retain the original producer's proof count. Native policies also
        // check positive evidence when the full upper bound remains unknown.
        effect_policy_checks: summaries
            .iter()
            .filter(|item| {
                item.effects == StateEffectCoverage::Proven
                    || function_contracts
                        .get(&item.symbol)
                        .filter(|contract| contract.native_subject.is_some())
                        .and_then(FunctionContract::effects)
                        .is_some()
            })
            .count(),
        alias_escape_uncertainties: summaries
            .iter()
            .map(|item| {
                item.uncertainty
                    .iter()
                    .filter(|value| {
                        value.contains("alias") || value.contains("receiver_state_invalidated")
                    })
                    .count()
            })
            .sum(),
        effect_fixed_point_iterations: iterations,
        violations: violations.len(),
    }
}

fn effect_counts(effects: impl Iterator<Item = FunctionEffect>) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for effect in effects {
        *counts.entry(effect.stable_id().into()).or_insert(0) += 1;
    }
    counts
}

fn effect_name(effect: FunctionEffect) -> &'static str {
    effect.stable_id()
}

fn effect_capabilities(effects: impl Iterator<Item = FunctionEffect>) -> Vec<EffectCapability> {
    effects
        .filter_map(capability_for_effect)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn capability_counts(
    capabilities: impl Iterator<Item = EffectCapability>,
) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for capability in capabilities {
        *counts.entry(capability.stable_id().into()).or_insert(0) += 1;
    }
    counts
}

fn effect_catalog() -> Vec<EffectDescriptor> {
    let mut catalog = EFFECTS
        .iter()
        .copied()
        .map(|effect| EffectDescriptor {
            id: effect.stable_id().into(),
            family: effect_family(effect),
            operation: effect_operation(effect).into(),
            capability: capability_for_effect(effect),
        })
        .collect::<Vec<_>>();
    catalog.sort_by(|left, right| left.id.cmp(&right.id));
    catalog
}

const fn effect_family(effect: FunctionEffect) -> EffectFamily {
    match effect {
        FunctionEffect::ReceiverStateRead
        | FunctionEffect::ReceiverStateWrite
        | FunctionEffect::OwnedStateRead
        | FunctionEffect::OwnedStateWrite => EffectFamily::State,
        FunctionEffect::ExternalInteraction => EffectFamily::External,
        FunctionEffect::FilesystemRead | FunctionEffect::FilesystemWrite => {
            EffectFamily::Filesystem
        }
        FunctionEffect::NetworkConnect
        | FunctionEffect::NetworkListen
        | FunctionEffect::NetworkIo => EffectFamily::Network,
        FunctionEffect::ProcessSpawn => EffectFamily::Process,
        FunctionEffect::EnvironmentRead | FunctionEffect::EnvironmentWrite => {
            EffectFamily::Environment
        }
        FunctionEffect::TimeWallRead | FunctionEffect::TimeMonotonicRead => EffectFamily::Time,
        FunctionEffect::RandomRead => EffectFamily::Randomness,
        FunctionEffect::MayPanic => EffectFamily::Panic,
        FunctionEffect::UnsafeExecution => EffectFamily::Unsafe,
    }
}

const fn effect_operation(effect: FunctionEffect) -> &'static str {
    match effect {
        FunctionEffect::ReceiverStateRead
        | FunctionEffect::OwnedStateRead
        | FunctionEffect::FilesystemRead
        | FunctionEffect::EnvironmentRead
        | FunctionEffect::TimeWallRead
        | FunctionEffect::TimeMonotonicRead
        | FunctionEffect::RandomRead => "read",
        FunctionEffect::ReceiverStateWrite
        | FunctionEffect::OwnedStateWrite
        | FunctionEffect::FilesystemWrite
        | FunctionEffect::EnvironmentWrite => "write",
        FunctionEffect::ExternalInteraction => "unclassified",
        FunctionEffect::NetworkConnect => "connect",
        FunctionEffect::NetworkListen => "listen",
        FunctionEffect::NetworkIo => "io",
        FunctionEffect::ProcessSpawn => "spawn",
        FunctionEffect::MayPanic => "possible",
        FunctionEffect::UnsafeExecution => "execute",
    }
}

fn operation_classification(
    operation: Option<&str>,
    state: OperationClassificationState,
    mut effects: Vec<FunctionEffect>,
    authority: &str,
    reason: &str,
    evidence: &CallSiteEvidence,
) -> OperationClassificationEvidence {
    effects.sort();
    effects.dedup();
    OperationClassificationEvidence {
        operation: operation.map(str::to_owned),
        state,
        effects,
        authority: authority.into(),
        reason: reason.into(),
        path: evidence.provenance().path().into(),
        line: evidence.provenance().location().line(),
        column: evidence.provenance().location().column(),
    }
}

fn last_segment(value: &str) -> &str {
    value.rsplit("::").next().unwrap_or(value)
}

/// Explains state/effect model construction failure.
#[derive(Debug)]
pub enum StateEffectAnalysisError {
    /// A catalog attempted to self-promote uninstalled qualified authority.
    UnacceptedSummaryAuthority,
    /// Actual supplied context lacked evidence or conflicted with known PSM facts.
    InvalidSummaryContext(String),
    /// Installed or selected operation summary authority is invalid.
    OperationSummary(OperationSummaryError),
    /// A supplied instantiation does not refer to an actual external PSM site.
    InvalidSummarySite(String),
    /// Canonical JSON serialization failed.
    Serialization(serde_json::Error),
    /// Normalized finding construction failed.
    Finding(FindingError),
    /// A Function Contract references a state absent from the distributed State Contracts.
    InvalidFunctionState {
        /// Executable symbol carrying the invalid obligation.
        symbol: String,
        /// Authored state target.
        target: String,
        /// Unknown state identity.
        state: String,
    },
}

impl Display for StateEffectAnalysisError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnacceptedSummaryAuthority => formatter.write_str(
                "operation catalog is not accepted installed authority or disclosed assumptions",
            ),
            Self::InvalidSummaryContext(reason) => {
                write!(formatter, "invalid actual summary context: {reason}")
            }
            Self::OperationSummary(error) => {
                write!(formatter, "invalid operation summary authority: {error}")
            }
            Self::InvalidSummarySite(site) => {
                write!(formatter, "unknown external summary site: {site}")
            }
            Self::Serialization(error) => {
                write!(formatter, "state/effect serialization failed: {error}")
            }
            Self::Finding(error) => write!(formatter, "state/effect finding failed: {error}"),
            Self::InvalidFunctionState {
                symbol,
                target,
                state,
            } => write!(
                formatter,
                "Function Contract `{symbol}` references unknown state `{state}` for `{target}`",
            ),
        }
    }
}

impl Error for StateEffectAnalysisError {}
impl From<serde_json::Error> for StateEffectAnalysisError {
    fn from(value: serde_json::Error) -> Self {
        Self::Serialization(value)
    }
}
impl From<FindingError> for StateEffectAnalysisError {
    fn from(value: FindingError) -> Self {
        Self::Finding(value)
    }
}

/// Returns the registered finite effect vocabulary without executing analysis.
#[must_use]
pub fn registered_effect_catalog() -> Vec<EffectDescriptor> {
    effect_catalog()
}
