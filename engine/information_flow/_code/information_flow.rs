//! Deterministic interprocedural information-flow analysis over canonical PSM facts.

pub(crate) const PROGRAM_INFOFLOW_RULE_SOURCE: &str =
    include_str!("../_data/program_infoflow_rule.json");

#[path = "policy.rs"]
mod policy;

#[path = "native_scalar_flow.rs"]
mod native_scalar_flow;
pub(crate) use native_scalar_flow::observe_lowered_native_scalar_flow;
pub use native_scalar_flow::{NativeScalarFlowObservation, observe_native_scalar_flow};

#[path = "operation.rs"]
mod operation;
pub use operation::{
    FLOW_CLAIM_SCHEMA, FLOW_PROFILE_ID, FlowAuthorParameters, FlowSelection,
    preview_operation_policy, validate_operation_claim_projection,
};

use crate::program_semantics::native_graph::ReturnUse;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::{self, Display, Formatter};

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::finding::{
    CanonicalFinding, EvaluatorProvenance, FindingCategory, FindingError, FindingLocation,
    FindingOccurrence, RuleFindingDefinition, SourceSpan,
};
use crate::program_semantics::{
    ExecutableSymbol, ProgramBody, ProgramExpression, ProgramPattern, ProgramProvenance,
    ProgramSemanticModel, ProgramStatement, ValueEndpoint,
};
use crate::semantic_analysis::{
    FunctionContract, FunctionInformationFlow, InformationFlowTarget, InformationFlowTransformKind,
    ResolvedFunctionContracts, SemanticAnalysisEvaluation,
};
use crate::state_effect_analysis::StateEffectAnalysisEvaluation;

pub use policy::{
    FacetDirection, INFORMATION_FLOW_POLICY_SCHEMA, INFORMATION_FLOW_POLICY_SCHEMA_VERSION,
    InformationFacet, InformationFlowPolicy, InformationFlowPolicyError,
    InformationFlowPolicySource, canonicalize_information_flow_policy_json,
    load_information_flow_policy,
};

/// Canonical Information Flow Analysis schema identity.
pub const INFORMATION_FLOW_ANALYSIS_SCHEMA: &str =
    "urn:fortress:schema:v2:information-flow-analysis";
/// Canonical Information Flow Analysis schema version.
pub const INFORMATION_FLOW_ANALYSIS_SCHEMA_VERSION: u16 = 2;
/// Semantic version of the information-flow analyzer.
pub const INFORMATION_FLOW_ANALYSIS_VERSION: &str = "2.0.1";
const NATIVE_FLOW_VERSION: &str = "2.3.0";
const STORAGE_FLOW_VERSION: &str = "2.6.0";
const PARTIAL_RETURN_VERSION: &str = "2.5.0";
const MIXED_FLOW_VERSION: &str = "2.4.1";
/// Stable analyzer identity.
pub const INFORMATION_FLOW_ANALYZER_ID: &str = "fortress-information-flow";
/// Normative information-flow rule identity.
pub const PROGRAM_INFOFLOW_RULE_ID: &str = "PROGRAM-INFOFLOW-001";

/// Public operation-policy schema guidance, independent of source preparation.
#[must_use]
pub const fn information_flow_policy_schema() -> &'static str {
    include_str!("../_data/flow_policy_schema_v2.json")
}

const UNSUPPORTED_SEMANTICS: &[&str] = &[
    "arbitrary_heap_alias_information_flow",
    "capability_to_symbol_realization",
    "complete_implicit_control_information_flow",
    "concurrency_interleaving_information_flow",
    "covert_and_timing_channels",
    "cryptographic_secrecy_proof",
    "database_row_level_information_flow",
    "external_api_information_flow_without_contract",
];

/// Authority explaining why one label is attached to a value.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FlowAuthority {
    /// A Function Contract introduced an authoritative source classification.
    ContractSource,
    /// Existing PSM data movement mechanically propagated a label.
    ProvenPropagation,
    /// An explicit contract endorsement increased integrity/trust.
    TrustedEndorsement,
    /// An explicit contract declassification reduced confidentiality restriction.
    TrustedDeclassification,
    /// Exact flow classification is unavailable.
    Unknown,
}

/// Independent epistemic state of one information-flow dimension.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum InformationFlowCoverage {
    /// Supported semantics completely establish the represented facts.
    Proven,
    /// Some represented facts are established while opaque flow remains.
    Partial,
    /// No exact classification is available.
    Unknown,
    /// The semantic class is outside v1.
    Unsupported,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
struct FlowNode {
    symbol: String,
    role: String,
    name: String,
}

impl FlowNode {
    fn new(symbol: impl Into<String>, role: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            symbol: symbol.into(),
            role: role.into(),
            name: name.into(),
        }
    }

    fn from_endpoint(endpoint: &ValueEndpoint) -> Self {
        Self::new(endpoint.symbol(), endpoint.role(), endpoint.name())
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
struct FlowEdge {
    producer: FlowNode,
    consumer: FlowNode,
    kind: String,
    path: String,
    line: u32,
    column: u32,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
struct LabelFact {
    supported_witness: bool,
    production_witness: bool,
    facet: String,
    level: String,
    authority: FlowAuthority,
    origin: String,
    chain: Vec<String>,
}

/// One exact trusted security boundary declared by a Function Contract.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct TrustedTransitionDiagnostic {
    kind: InformationFlowTransformKind,
    symbol: String,
    facet: String,
    from: String,
    to: String,
    input: String,
    output: String,
    contract_provenance: String,
    fingerprint: String,
}

impl TrustedTransitionDiagnostic {
    /// Returns endorsement or declassification.
    #[must_use]
    pub const fn kind(&self) -> InformationFlowTransformKind {
        self.kind
    }

    /// Returns the executable symbol containing the trusted transition.
    #[must_use]
    pub fn symbol(&self) -> &str {
        &self.symbol
    }

    /// Returns the project-defined information facet.
    #[must_use]
    pub fn facet(&self) -> &str {
        &self.facet
    }

    /// Returns the declared source level.
    #[must_use]
    pub fn from(&self) -> &str {
        &self.from
    }

    /// Returns the declared target level.
    #[must_use]
    pub fn to(&self) -> &str {
        &self.to
    }

    /// Returns exact Function Contract provenance.
    #[must_use]
    pub fn contract_provenance(&self) -> &str {
        &self.contract_provenance
    }
}

/// One supported source-to-sink information-flow contradiction.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct InformationFlowViolation {
    id: String,
    symbol: String,
    facet: String,
    sink_target: String,
    required: String,
    contradicting_levels: Vec<String>,
    source_chain: Vec<String>,
    message: String,
    path: String,
    line: u32,
    column: u32,
    advisory: bool,
}

/// One function's compositional information-flow summary.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct InformationFlowSummary {
    symbol: String,
    sources: Vec<String>,
    sinks: Vec<String>,
    return_labels: Vec<LabelFact>,
    field_flows: Vec<String>,
    trusted_transitions: Vec<String>,
    uncertainty: Vec<String>,
    explicit_value_propagation: InformationFlowCoverage,
    field_propagation: InformationFlowCoverage,
    interprocedural_propagation: InformationFlowCoverage,
    sink_verification: InformationFlowCoverage,
}

impl InformationFlowSummary {
    /// Returns the governed executable symbol.
    #[must_use]
    pub fn symbol(&self) -> &str {
        &self.symbol
    }
}

/// Deterministic aggregate information-flow counts and coverage states.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct InformationFlowCoverageSummary {
    functions: usize,
    classified_sources: usize,
    declared_sinks: usize,
    sink_checks: usize,
    sink_violations: usize,
    interprocedural_flow_facts: usize,
    field_flow_facts: usize,
    endorsements: usize,
    declassifications: usize,
    unknown_sinks: usize,
    fixed_point_iterations: usize,
    explicit_value_propagation: InformationFlowCoverage,
    field_propagation: InformationFlowCoverage,
    interprocedural_propagation: InformationFlowCoverage,
    sink_verification: InformationFlowCoverage,
    source_classification: InformationFlowCoverage,
    trusted_transition_coverage: InformationFlowCoverage,
    implicit_control_flow: InformationFlowCoverage,
    external_flow: InformationFlowCoverage,
}

impl InformationFlowCoverageSummary {
    /// Returns the supported violation count.
    #[must_use]
    pub const fn violations(self) -> usize {
        self.sink_violations
    }
}

/// Canonical deterministic Information Flow Analysis v1 derived Info.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct InformationFlowAnalysisModel {
    #[serde(skip)]
    digest_memo: crate::program_semantics::ModelDigestMemo,
    #[serde(rename = "$schema")]
    schema: String,
    schema_version: u16,
    semantic_version: String,
    project_id: Option<String>,
    psm_digest: String,
    semantic_analysis_digest: String,
    state_effect_digest: String,
    information_flow_policy_digest: String,
    function_contract_digest: String,
    facets: Vec<InformationFacet>,
    summaries: Vec<InformationFlowSummary>,
    violations: Vec<InformationFlowViolation>,
    trusted_transition_diagnostics: Vec<TrustedTransitionDiagnostic>,
    coverage: InformationFlowCoverageSummary,
    unsupported_semantics: Vec<String>,
    operation_profile_selected: bool,
    operation_claims: Vec<operation::OperationClaim>,
}

impl InformationFlowAnalysisModel {
    pub(crate) fn proves_native_sinks(&self, psm_digest: &str) -> bool {
        self.psm_digest == psm_digest
            && matches!(
                self.semantic_version.as_str(),
                NATIVE_FLOW_VERSION
                    | MIXED_FLOW_VERSION
                    | PARTIAL_RETURN_VERSION
                    | STORAGE_FLOW_VERSION
            )
            && self.coverage.source_classification == InformationFlowCoverage::Proven
            && self.coverage.sink_verification == InformationFlowCoverage::Proven
            && self.coverage.declared_sinks > 0
            && self.coverage.sink_checks == self.coverage.declared_sinks
            && self.violations.is_empty()
            && !self.operation_profile_selected
    }

    /// Returns the original profile-selection fact without re-evaluation.
    #[must_use]
    pub const fn operation_profile_selected(&self) -> bool {
        self.operation_profile_selected
    }

    /// Serializes only the existing operation claims, in their canonical order.
    /// No propagation, applicability, authority or evidence conclusion is changed.
    pub fn operation_claim_projections(
        &self,
    ) -> impl Iterator<Item = Result<serde_json::Value, serde_json::Error>> + '_ {
        self.operation_claims.iter().map(serde_json::to_value)
    }

    /// Returns the immutable upstream semantic analysis digest binding.
    #[must_use]
    pub fn semantic_analysis_digest(&self) -> &str {
        &self.semantic_analysis_digest
    }
    /// Returns the immutable upstream state effect digest binding.
    #[must_use]
    pub fn state_effect_digest(&self) -> &str {
        &self.state_effect_digest
    }

    /// Returns claim identities and conditional assumptions for one exact owner.
    /// This projection does not re-evaluate propagation or establish transformations.
    #[must_use]
    pub fn operation_provenance_for_module(&self, module: &str) -> (Vec<String>, Vec<String>) {
        operation::module_provenance(&self.operation_claims, module)
    }

    /// Returns the exact PSM identity consumed by this immutable analysis.
    #[must_use]
    pub fn psm_digest(&self) -> &str {
        &self.psm_digest
    }

    /// Returns whether an explicitly selected operation claim remains unevaluable.
    #[must_use]
    pub fn has_unevaluable_operations(&self) -> bool {
        self.operation_claims
            .iter()
            .any(operation::OperationClaim::is_unevaluable)
    }

    /// Returns whether an authored declaration governs any sink.
    #[must_use]
    pub fn has_applicable_sinks(&self) -> bool {
        self.coverage.declared_sinks > 0
            || self
                .operation_claims
                .iter()
                .any(operation::OperationClaim::is_applicable)
    }
    /// Returns supported contradictions.
    #[must_use]
    pub fn violations(&self) -> &[InformationFlowViolation] {
        &self.violations
    }

    /// Returns all explicit trusted security boundaries.
    #[must_use]
    pub fn trusted_transition_diagnostics(&self) -> &[TrustedTransitionDiagnostic] {
        &self.trusted_transition_diagnostics
    }

    /// Returns aggregate coverage.
    #[must_use]
    pub const fn coverage(&self) -> InformationFlowCoverageSummary {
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
        let mut output = serde_json::to_string_pretty(self)?;
        output.push('\n');
        Ok(output)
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

/// Rule-facing information-flow evaluation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InformationFlowEvaluation {
    model: InformationFlowAnalysisModel,
    findings: Vec<CanonicalFinding>,
}

impl InformationFlowEvaluation {
    /// Returns the canonical derived model.
    #[must_use]
    pub const fn model(&self) -> &InformationFlowAnalysisModel {
        &self.model
    }

    /// Returns PROGRAM-INFOFLOW-001 findings.
    #[must_use]
    pub fn findings(&self) -> &[CanonicalFinding] {
        &self.findings
    }
}

/// Propagates project-defined classifications over canonical PSM flow facts.
///
/// # Errors
///
/// Returns a typed error for invalid policy references, invalid trusted
/// transitions, canonical serialization, or finding construction.
#[allow(clippy::too_many_lines)]
pub fn analyze_information_flow(
    psm: &ProgramSemanticModel,
    semantic: &SemanticAnalysisEvaluation,
    state_effect: &StateEffectAnalysisEvaluation,
    policy: &InformationFlowPolicy,
    contracts: &ResolvedFunctionContracts,
    standard_edition: &str,
) -> Result<InformationFlowEvaluation, InformationFlowAnalysisError> {
    analyze_information_flow_with_profile(
        psm,
        semantic,
        state_effect,
        policy,
        contracts,
        standard_edition,
        false,
    )
}

/// Evaluates the bounded operation envelope only under explicit profile selection.
/// Classification declarations and trusted transformations remain authored assumptions.
///
/// # Errors
/// Rejects stale, ambiguous, unsupported or malformed bindings without selecting a fallback.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub fn analyze_information_flow_with_profile(
    psm: &ProgramSemanticModel,
    semantic: &SemanticAnalysisEvaluation,
    state_effect: &StateEffectAnalysisEvaluation,
    policy: &InformationFlowPolicy,
    contracts: &ResolvedFunctionContracts,
    standard_edition: &str,
    operation_profile_selected: bool,
) -> Result<InformationFlowEvaluation, InformationFlowAnalysisError> {
    analyze_information_flow_with_selection(
        psm,
        semantic,
        state_effect,
        policy,
        contracts,
        standard_edition,
        &FlowSelection {
            project: operation_profile_selected,
            modules: BTreeSet::new(),
        },
    )
}

/// Evaluates declared sinks within existing project or Module profile selections.
///
/// # Errors
/// Rejects invalid authority, bindings, policy or bounded propagation inputs.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub fn analyze_information_flow_with_selection(
    psm: &ProgramSemanticModel,
    semantic: &SemanticAnalysisEvaluation,
    state_effect: &StateEffectAnalysisEvaluation,
    policy: &InformationFlowPolicy,
    contracts: &ResolvedFunctionContracts,
    standard_edition: &str,
    selection: &FlowSelection,
) -> Result<InformationFlowEvaluation, InformationFlowAnalysisError> {
    let operation_profile_selected = selection.project || !selection.modules.is_empty();
    validate_contract_policy(policy, contracts)?;
    let mut unresolved = Vec::new();
    let (mut edges, field_edge_count) = flow_edges(psm, Some(&mut unresolved));
    edges.sort();
    edges.dedup();
    let mut facts: BTreeMap<FlowNode, BTreeMap<String, BTreeSet<LabelFact>>> = BTreeMap::new();
    let mut barriers = BTreeSet::new();
    let mut diagnostics = Vec::new();
    let mut classified_sources = 0;
    for contract in contracts.contracts() {
        let Some(flow) = contract.information_flow() else {
            continue;
        };
        for source in flow.sources() {
            classified_sources += 1;
            let node = target_node(contract.symbol(), source.target());
            insert_fact(
                &mut facts,
                node,
                LabelFact {
                    supported_witness: true,
                    production_witness: true,
                    facet: source.facet().into(),
                    level: source.level().into(),
                    authority: FlowAuthority::ContractSource,
                    origin: format!("{}:{}", contract.symbol(), source.target().identity()),
                    chain: vec![format!("contract_source:{}", contract.symbol())],
                },
            );
        }
        for ensure in flow.ensures() {
            let node = target_node(contract.symbol(), ensure.target());
            insert_fact(
                &mut facts,
                node,
                LabelFact {
                    supported_witness: true,
                    production_witness: true,
                    facet: ensure.facet().into(),
                    level: ensure.level().into(),
                    authority: FlowAuthority::ContractSource,
                    origin: format!("{}:{}", contract.symbol(), ensure.target().identity()),
                    chain: vec![format!("contract_ensure:{}", contract.symbol())],
                },
            );
        }
        for transform in flow.transforms() {
            barriers.insert((
                target_node(contract.symbol(), transform.output()),
                transform.facet().to_owned(),
            ));
            diagnostics.push(trusted_transition_diagnostic(contract, transform));
        }
    }
    let mut operation_facts = facts.clone();
    let mut operation_barriers = barriers.clone();
    operation::seed(
        psm,
        policy,
        &mut operation_facts,
        &mut operation_barriers,
        operation_profile_selected,
    )?;
    diagnostics.sort();
    diagnostics.dedup();

    let mut iterations = 0;
    let native_count = psm
        .native_graphs()
        .into_iter()
        .flatten()
        .map(|graph| graph.symbols.len())
        .sum::<usize>();
    let functions = psm.symbols().len() + native_count;
    let limit = functions.saturating_mul(4).max(16);
    let mut budget = (native_count > 0)
        .then(|| operation::FactBudget::new(&facts))
        .transpose()?;
    let value_converged = loop {
        iterations += 1;
        let changed = if let Some(budget) = budget.as_mut() {
            let mut changed = propagate_edges_using(
                &edges,
                &barriers,
                &mut facts,
                None,
                &mut |facts, node, fact| budget.insert(facts, node, fact),
            )?;
            changed |= apply_trusted_transitions_using(
                contracts,
                &mut facts,
                &mut |facts, node, fact| budget.insert(facts, node, fact),
            )?;
            changed
        } else {
            let mut changed = propagate_edges(&edges, &barriers, &mut facts);
            changed |= apply_trusted_transitions(contracts, &mut facts);
            changed
        };
        if !changed || iterations >= limit {
            break !changed;
        }
    };

    let possible_returns = psm
        .native_graphs()
        .into_iter()
        .flatten()
        .flat_map(|graph| {
            graph
                .effect_calls()
                .filter(|call| call.partial_return_flow.is_some())
                .map(|call| call.caller.as_str())
        })
        .collect::<BTreeSet<_>>();
    unresolved.extend(possible_returns.iter().map(|id| (*id).to_owned()));
    let uncertain_returns = unresolved_returns(psm, state_effect, unresolved);
    let mut incomplete = BTreeSet::new();
    let (mut violations, sink_checks, unknown_sinks, declared_sinks) = check_sinks(
        psm,
        policy,
        contracts,
        &facts,
        &uncertain_returns,
        &mut incomplete,
    );
    // Reuse the same finite algebra with the stricter declared-operation envelope.
    // Legacy Function Contract conclusions keep their original propagation inputs.
    let mut converged = false;
    if operation_profile_selected && !policy.sinks.is_empty() {
        let qualities = operation::qualities(psm);
        operation::qualify_seeds(&mut operation_facts, &qualities);
        let (mut operation_edges, _) = flow_edges(psm, None);
        for edge in &mut operation_edges {
            if edge.kind == "psm:returntoconsumer"
                && psm
                    .calls()
                    .iter()
                    .filter(|call| call.callee() == Some(edge.producer.symbol.as_str()))
                    .map(|call| call.evidence().len())
                    .sum::<usize>()
                    > 1
            {
                edge.kind = "opaque_shared_call_context".into();
            }
        }
        operation_edges.sort();
        operation_edges.dedup();

        let mut budget = operation::FactBudget::new(&operation_facts)?;
        let operation_limit = operation_edges
            .len()
            .saturating_add(policy.transforms.len())
            .saturating_add(contracts.len())
            .clamp(16, 8192);
        for _ in 0..operation_limit {
            let mut changed = propagate_edges_using(
                &operation_edges,
                &operation_barriers,
                &mut operation_facts,
                Some(&qualities),
                &mut |facts, node, fact| budget.insert(facts, node, fact),
            )?;
            if operation_profile_selected {
                changed |= operation::transform(psm, policy, &mut operation_facts, &mut budget)?;
            }
            changed |= apply_trusted_transitions_using(
                contracts,
                &mut operation_facts,
                &mut |facts, node, mut fact| {
                    fact.chain.push(format!(
                        "DECLARED_ASSUMPTION:legacy_function_contract:{}",
                        contracts.digest()
                    ));
                    budget.insert(facts, node, fact)
                },
            )?;
            if !changed {
                converged = true;
                break;
            }
        }
    }
    let (operation_claims, operation_violations) = operation::claims(
        psm,
        policy,
        &operation_facts,
        selection,
        converged,
        standard_edition,
    )?;
    let operation_sinks = operation_claims
        .iter()
        .filter(|claim| claim.is_applicable())
        .count();
    let declared_sinks = declared_sinks + operation_sinks;
    let sink_checks = sink_checks + operation_sinks;
    let unknown_sinks = unknown_sinks
        + operation_claims
            .iter()
            .filter(|claim| claim.is_unevaluable())
            .count();
    let classified_sources = classified_sources
        + if operation_profile_selected {
            policy.sources.len()
        } else {
            0
        };
    violations.extend(operation_violations);
    violations.sort();
    violations.dedup();
    let native_version = if possible_returns.is_empty() {
        NATIVE_FLOW_VERSION
    } else if psm.native_graphs().into_iter().flatten().any(|graph| {
        graph
            .effect_calls()
            .any(crate::program_semantics::native_graph::NativeGraphCall::returns_through_storage)
    }) {
        STORAGE_FLOW_VERSION
    } else {
        PARTIAL_RETURN_VERSION
    };
    let findings = violations
        .iter()
        .map(|violation| {
            finding(
                violation,
                standard_edition,
                contracts
                    .get(&violation.symbol)
                    .and_then(|c| c.native_subject.as_ref())
                    .map(|subject| (subject, native_version)),
            )
        })
        .collect::<Result<Vec<_>, _>>()?;
    let native_sinks_proven = native_count > 0
        && value_converged
        && !operation_profile_selected
        && policy.is_authored()
        && declared_sinks > 0
        && unknown_sinks == 0
        && sink_checks == declared_sinks
        && violations.is_empty()
        && native_return_sinks_closed(psm, contracts, &facts);
    let summaries = summaries(
        psm,
        contracts,
        &facts,
        &violations,
        field_edge_count,
        native_sinks_proven,
        (&incomplete, &possible_returns),
    );
    let interprocedural_flow_facts = edges
        .iter()
        .filter(|edge| edge.producer.symbol != edge.consumer.symbol)
        .filter(|edge| facts.contains_key(&edge.producer))
        .count();
    let endorsements = diagnostics
        .iter()
        .filter(|item| item.kind == InformationFlowTransformKind::Endorsement)
        .count();
    let declassifications = diagnostics.len() - endorsements;
    let coverage = InformationFlowCoverageSummary {
        functions,
        classified_sources,
        declared_sinks,
        sink_checks,
        sink_violations: violations.len(),
        interprocedural_flow_facts,
        field_flow_facts: field_edge_count,
        endorsements,
        declassifications,
        unknown_sinks,
        fixed_point_iterations: iterations,
        explicit_value_propagation: if native_count > 0 || !incomplete.is_empty() {
            InformationFlowCoverage::Partial
        } else {
            InformationFlowCoverage::Proven
        },
        field_propagation: if psm.mutations().is_empty() {
            InformationFlowCoverage::Unknown
        } else {
            InformationFlowCoverage::Partial
        },
        interprocedural_propagation: if native_count > 0
            || psm.calls().iter().any(|call| call.callee().is_none())
        {
            InformationFlowCoverage::Partial
        } else {
            InformationFlowCoverage::Proven
        },
        sink_verification: if declared_sinks == 0 {
            InformationFlowCoverage::Unknown
        } else if unknown_sinks == 0 && (native_count == 0 || native_sinks_proven) {
            InformationFlowCoverage::Proven
        } else {
            InformationFlowCoverage::Partial
        },
        source_classification: if classified_sources == 0 {
            InformationFlowCoverage::Unknown
        } else if policy.is_authored() {
            InformationFlowCoverage::Proven
        } else {
            InformationFlowCoverage::Unknown
        },
        trusted_transition_coverage: if diagnostics.is_empty() {
            InformationFlowCoverage::Unknown
        } else {
            InformationFlowCoverage::Proven
        },
        implicit_control_flow: InformationFlowCoverage::Unsupported,
        external_flow: InformationFlowCoverage::Unknown,
    };
    let model = InformationFlowAnalysisModel {
        digest_memo: crate::program_semantics::ModelDigestMemo::default(),
        schema: INFORMATION_FLOW_ANALYSIS_SCHEMA.into(),
        schema_version: INFORMATION_FLOW_ANALYSIS_SCHEMA_VERSION,
        semantic_version: if !possible_returns.is_empty() {
            native_version
        } else if native_count > 0 && !psm.symbols().is_empty() {
            MIXED_FLOW_VERSION
        } else if native_count > 0 {
            NATIVE_FLOW_VERSION
        } else {
            INFORMATION_FLOW_ANALYSIS_VERSION
        }
        .into(),
        project_id: psm.project_id().map(str::to_owned),
        psm_digest: psm.digest()?,
        semantic_analysis_digest: semantic.model().digest()?,
        state_effect_digest: state_effect.model().digest()?,
        information_flow_policy_digest: policy.digest().into(),
        function_contract_digest: contracts.digest().into(),
        facets: policy.facets().cloned().collect(),
        summaries,
        violations,
        trusted_transition_diagnostics: diagnostics,
        coverage,
        unsupported_semantics: UNSUPPORTED_SEMANTICS
            .iter()
            .map(|value| (*value).into())
            .collect(),
        operation_profile_selected,
        operation_claims,
    };
    Ok(InformationFlowEvaluation { model, findings })
}

fn validate_contract_policy(
    policy: &InformationFlowPolicy,
    contracts: &ResolvedFunctionContracts,
) -> Result<(), InformationFlowAnalysisError> {
    for contract in contracts.contracts() {
        let Some(flow) = contract.information_flow() else {
            continue;
        };
        for (facet, level) in flow
            .sources()
            .iter()
            .map(|item| (item.facet(), item.level()))
            .chain(
                flow.ensures()
                    .iter()
                    .map(|item| (item.facet(), item.level())),
            )
        {
            resolve_level(policy, contract.symbol(), facet, level)?;
        }
        for requirement in flow.requires() {
            if let Some(level) = requirement.minimum() {
                resolve_level(policy, contract.symbol(), requirement.facet(), level)?;
            }
            if let Some(level) = requirement.maximum() {
                resolve_level(policy, contract.symbol(), requirement.facet(), level)?;
            }
        }
        for transform in flow.transforms() {
            let facet = policy.facet(transform.facet()).ok_or_else(|| {
                InformationFlowAnalysisError::UnknownFacet {
                    symbol: contract.symbol().into(),
                    facet: transform.facet().into(),
                }
            })?;
            let from = resolve_level(
                policy,
                contract.symbol(),
                transform.facet(),
                transform.from(),
            )?;
            let to = resolve_level(policy, contract.symbol(), transform.facet(), transform.to())?;
            let valid = match transform.kind() {
                InformationFlowTransformKind::Endorsement => {
                    facet.direction() == FacetDirection::HigherIsStronger && to > from
                }
                InformationFlowTransformKind::Declassification => {
                    facet.direction() == FacetDirection::HigherIsMoreRestricted && to < from
                }
            };
            if !valid {
                return Err(InformationFlowAnalysisError::InvalidTrustedTransition {
                    symbol: contract.symbol().into(),
                    facet: transform.facet().into(),
                    from: transform.from().into(),
                    to: transform.to().into(),
                });
            }
        }
    }
    Ok(())
}

fn resolve_level(
    policy: &InformationFlowPolicy,
    symbol: &str,
    facet_id: &str,
    level: &str,
) -> Result<usize, InformationFlowAnalysisError> {
    let facet =
        policy
            .facet(facet_id)
            .ok_or_else(|| InformationFlowAnalysisError::UnknownFacet {
                symbol: symbol.into(),
                facet: facet_id.into(),
            })?;
    facet
        .index_of(level)
        .ok_or_else(|| InformationFlowAnalysisError::UnknownLevel {
            symbol: symbol.into(),
            facet: facet_id.into(),
            level: level.into(),
        })
}

fn target_node(symbol: &str, target: &InformationFlowTarget) -> FlowNode {
    match target {
        InformationFlowTarget::Parameter { name } => FlowNode::new(symbol, "parameter", name),
        InformationFlowTarget::Receiver => FlowNode::new(symbol, "parameter", "self"),
        InformationFlowTarget::Return => FlowNode::new(symbol, "return", "return"),
    }
}

fn insert_fact(
    facts: &mut BTreeMap<FlowNode, BTreeMap<String, BTreeSet<LabelFact>>>,
    node: FlowNode,
    mut fact: LabelFact,
) -> bool {
    let existing = facts
        .entry(node)
        .or_default()
        .entry(fact.facet.clone())
        .or_default();
    if let Some(previous) = existing
        .iter()
        .find(|candidate| candidate.level == fact.level && candidate.origin == fact.origin)
        .cloned()
    {
        if (previous.production_witness || !fact.production_witness)
            && (previous.supported_witness || !fact.supported_witness)
        {
            return false;
        }
        fact.supported_witness |= previous.supported_witness;
        fact.production_witness |= previous.production_witness;
        existing.remove(&previous);
    }
    existing.insert(fact)
}

// A straight chain of copies can shadow a parameter. Keep its original
// source separate from prior uses of the same spelling.
fn copied_returns(psm: &ProgramSemanticModel) -> BTreeMap<&ProgramProvenance, FlowNode> {
    let parameters = psm
        .symbols()
        .iter()
        .flat_map(|s| s.parameters().iter().map(move |p| (s.id(), p.name())))
        .collect::<BTreeSet<_>>();
    let mut result = BTreeMap::new();
    for body in psm.bodies() {
        let mut copies = BTreeMap::<&str, &str>::new();
        for statement in body.statements() {
            match statement {
                ProgramStatement::Let {
                    pattern: ProgramPattern::Binding { name },
                    value: Some(ProgramExpression::Binding { name: source }),
                    ..
                } => {
                    let original = copies.get(source.as_str()).copied().unwrap_or(source);
                    copies.insert(name, original);
                }
                ProgramStatement::Return {
                    value: Some(ProgramExpression::Binding { name }),
                    provenance,
                } => {
                    if let Some(&original) = copies.get(name.as_str())
                        && original != name
                        && parameters.contains(&(body.symbol(), name.as_str()))
                        && parameters.contains(&(body.symbol(), original))
                    {
                        result.insert(
                            provenance,
                            FlowNode::new(body.symbol(), "parameter", original),
                        );
                    }
                    break;
                }
                _ => break,
            }
        }
    }
    result
}

// A call's arguments alone are not evidence that they reach its result.
// Only consume a uniquely bound return. A shared parameter context could
// otherwise mix labels from independent call sites.
#[derive(Default)]
struct BodyReturns<'a> {
    copies: BTreeMap<&'a ProgramProvenance, FlowNode>,
    calls: BTreeMap<&'a ProgramProvenance, Option<(&'a str, &'a str)>>,
    unresolved: Vec<String>,
}

impl<'a> BodyReturns<'a> {
    fn new(psm: &'a ProgramSemanticModel) -> Self {
        let mut counts = BTreeMap::<&str, usize>::new();
        for call in psm.calls() {
            if let Some(target) = call.callee() {
                *counts.entry(target).or_default() += call.evidence().len();
            }
        }
        let mut calls = BTreeMap::new();
        for call in psm.calls() {
            for site in call.evidence() {
                let binding = call
                    .callee()
                    .filter(|target| counts.get(target) == Some(&1))
                    .map(|target| (site.reference(), target));
                calls
                    .entry(site.provenance())
                    .and_modify(|old| *old = None)
                    .or_insert(binding);
            }
        }
        Self {
            copies: copied_returns(psm),
            calls,
            unresolved: Vec::new(),
        }
    }
}

fn flow_edges(
    psm: &ProgramSemanticModel,
    unresolved: Option<&mut Vec<String>>,
) -> (Vec<FlowEdge>, usize) {
    let mut returns = unresolved
        .as_ref()
        .map(|_| BodyReturns::new(psm))
        .unwrap_or_default();
    let mut edges = psm
        .value_transfers()
        .iter()
        .map(|transfer| FlowEdge {
            producer: returns
                .copies
                .get(transfer.provenance())
                .filter(|_| transfer.consumer().role() == "return")
                .cloned()
                .unwrap_or_else(|| FlowNode::from_endpoint(transfer.producer())),
            consumer: FlowNode::from_endpoint(transfer.consumer()),
            kind: format!("psm:{:?}", transfer.kind()).to_lowercase(),
            path: transfer.provenance().path().into(),
            line: transfer.provenance().location().line(),
            column: transfer.provenance().location().column(),
        })
        .collect::<Vec<_>>();
    let mut nodes = BTreeSet::new();
    for edge in &edges {
        nodes.insert(edge.producer.clone());
        nodes.insert(edge.consumer.clone());
    }
    for graph in psm.native_graphs().into_iter().flatten() {
        for call in graph
            .effect_calls()
            .filter(|call| call.transfers_boolean() || call.partial_return_flow.is_some())
        {
            let Some(target) = call.callee.as_deref() else {
                continue;
            };
            let (path, line, column) = native_flow_site(&call.site);
            edges.push(FlowEdge {
                producer: FlowNode::new(target, "return", "return"),
                consumer: FlowNode::new(&call.caller, "return", "return"),
                kind: match call.partial_return_flow {
                    None => "psm:returntoconsumer",
                    Some(ReturnUse::Direct | ReturnUse::Negated) => "psm:possible_return",
                    Some(ReturnUse::Local) => "psm:local_return",
                    Some(ReturnUse::Slice) => "psm:slice_return",
                    Some(ReturnUse::Map) => "psm:map_return",
                    Some(ReturnUse::Channel) => "psm:channel_return",
                    Some(ReturnUse::Atomic) => "psm:atomic_return",
                }
                .into(),
                path: path.into(),
                line,
                column,
            });
        }
    }
    add_parameter_identity_edges(psm, &mut edges);
    add_binding_identity_edges(&nodes, &mut edges);
    if let Some(missing) = unresolved {
        for body in psm.bodies() {
            body_edges(body, body.statements(), &mut edges, &mut returns);
        }
        *missing = returns.unresolved;
    }
    let field_edges = add_field_edges(psm, &mut edges);
    (edges, field_edges)
}

fn add_parameter_identity_edges(psm: &ProgramSemanticModel, edges: &mut Vec<FlowEdge>) {
    for symbol in psm.symbols() {
        for parameter in symbol.parameters() {
            let named = FlowNode::new(symbol.id(), "parameter", parameter.name());
            let positional = FlowNode::new(
                symbol.id(),
                "parameter",
                format!("parameter:{}", parameter.position()),
            );
            edges.push(FlowEdge {
                producer: named.clone(),
                consumer: positional.clone(),
                kind: "psm:parameter_identity".into(),
                path: parameter.provenance().path().into(),
                line: parameter.provenance().location().line(),
                column: parameter.provenance().location().column(),
            });
            edges.push(FlowEdge {
                producer: positional,
                consumer: named,
                kind: "psm:parameter_identity".into(),
                path: parameter.provenance().path().into(),
                line: parameter.provenance().location().line(),
                column: parameter.provenance().location().column(),
            });
        }
    }
}

fn add_binding_identity_edges(nodes: &BTreeSet<FlowNode>, edges: &mut Vec<FlowEdge>) {
    let mut candidates = BTreeMap::<(&str, &str), Vec<&FlowNode>>::new();
    for node in nodes
        .iter()
        .filter(|node| matches!(node.role.as_str(), "argument" | "expression" | "place"))
    {
        candidates
            .entry((node.symbol.as_str(), node.name.as_str()))
            .or_default()
            .push(node);
    }
    for binding in nodes
        .iter()
        .filter(|node| matches!(node.role.as_str(), "binding" | "parameter"))
    {
        for &candidate in candidates
            .get(&(binding.symbol.as_str(), binding.name.as_str()))
            .into_iter()
            .flatten()
        {
            edges.push(FlowEdge {
                producer: binding.clone(),
                consumer: candidate.clone(),
                kind: "psm:binding_identity".into(),
                path: "<derived-psm-binding-identity>".into(),
                line: 1,
                column: 1,
            });
            edges.push(FlowEdge {
                producer: candidate.clone(),
                consumer: binding.clone(),
                kind: "psm:binding_identity".into(),
                path: "<derived-psm-binding-identity>".into(),
                line: 1,
                column: 1,
            });
        }
    }
}

fn add_field_edges(psm: &ProgramSemanticModel, edges: &mut Vec<FlowEdge>) -> usize {
    let mut field_edges = 0;
    for mutation in psm.mutations() {
        if let (Some(owner), Some(field)) = (
            mutation.target().nominal_owner(),
            mutation.target().field_name(),
        ) {
            let target = FlowNode::new(owner, "field", field);
            for producer in expression_sources(mutation.symbol(), mutation.value()) {
                edges.push(edge_from_provenance(
                    producer,
                    target.clone(),
                    "psm:field_write",
                    mutation.provenance(),
                ));
                field_edges += 1;
            }
        }
    }
    for read in psm.state_reads() {
        if let (Some(owner), Some(field)) =
            (read.place().nominal_owner(), read.place().field_name())
        {
            let producer = FlowNode::new(owner, "field", field);
            let consumer = FlowNode::new(read.symbol(), "field_read", format!("?.{field}"));
            edges.push(edge_from_provenance(
                producer,
                consumer,
                "psm:field_read",
                read.provenance(),
            ));
            field_edges += 1;
        }
    }
    field_edges
}

fn body_edges(
    body: &ProgramBody,
    statements: &[ProgramStatement],
    edges: &mut Vec<FlowEdge>,
    returns: &mut BodyReturns<'_>,
) {
    for statement in statements {
        match statement {
            ProgramStatement::Let {
                pattern,
                value: Some(value),
                provenance,
            } => {
                let targets = pattern_bindings(pattern)
                    .into_iter()
                    .map(|name| FlowNode::new(body.symbol(), "binding", name))
                    .collect::<Vec<_>>();
                add_expression_edges(
                    body.symbol(),
                    value,
                    &targets,
                    "psm:construction",
                    provenance,
                    edges,
                );
            }
            ProgramStatement::Assign {
                target,
                value,
                provenance,
            } => add_expression_edges(
                body.symbol(),
                value,
                &[FlowNode::new(body.symbol(), "place", target)],
                "psm:assignment",
                provenance,
                edges,
            ),
            ProgramStatement::Return {
                value: Some(ProgramExpression::Call { reference, .. }),
                provenance,
            } => {
                if let Some(Some((observed, target))) = returns.calls.get(provenance)
                    && reference == *observed
                {
                    edges.push(edge_from_provenance(
                        FlowNode::new(*target, "return", "return"),
                        FlowNode::new(body.symbol(), "return", "return"),
                        "psm:returntoconsumer",
                        provenance,
                    ));
                } else {
                    returns.unresolved.push(body.symbol().into());
                }
            }
            ProgramStatement::Return { provenance, .. }
                if returns.copies.contains_key(provenance) =>
            {
                edges.push(edge_from_provenance(
                    returns.copies[provenance].clone(),
                    FlowNode::new(body.symbol(), "return", "return"),
                    "psm:return",
                    provenance,
                ));
            }
            ProgramStatement::Return {
                value: Some(value),
                provenance,
            } => add_expression_edges(
                body.symbol(),
                value,
                &[FlowNode::new(body.symbol(), "return", "return")],
                "psm:return",
                provenance,
                edges,
            ),
            ProgramStatement::Expression { .. }
            | ProgramStatement::Let { value: None, .. }
            | ProgramStatement::Return { value: None, .. }
            | ProgramStatement::AbruptExit { .. } => {}
            ProgramStatement::If {
                then_branch,
                else_branch,
                ..
            } => {
                body_edges(body, then_branch, edges, returns);
                body_edges(body, else_branch, edges, returns);
            }
            ProgramStatement::Match { arms, .. } => {
                for arm in arms {
                    body_edges(body, arm.body(), edges, returns);
                }
            }
            ProgramStatement::WhileLet { body: nested, .. } => {
                body_edges(body, nested, edges, returns);
            }
        }
    }
}

fn add_expression_edges(
    symbol: &str,
    expression: &ProgramExpression,
    targets: &[FlowNode],
    kind: &str,
    provenance: &ProgramProvenance,
    edges: &mut Vec<FlowEdge>,
) {
    for source in expression_sources(symbol, expression) {
        for target in targets {
            edges.push(edge_from_provenance(
                source.clone(),
                target.clone(),
                kind,
                provenance,
            ));
        }
    }
}

fn edge_from_provenance(
    producer: FlowNode,
    consumer: FlowNode,
    kind: &str,
    provenance: &ProgramProvenance,
) -> FlowEdge {
    FlowEdge {
        producer,
        consumer,
        kind: kind.into(),
        path: provenance.path().into(),
        line: provenance.location().line(),
        column: provenance.location().column(),
    }
}

fn pattern_bindings(pattern: &ProgramPattern) -> Vec<String> {
    let mut result = Vec::new();
    match pattern {
        ProgramPattern::Binding { name } => result.push(name.clone()),
        ProgramPattern::Variant { fields, .. } => {
            for field in fields {
                result.extend(pattern_bindings(field));
            }
        }
        ProgramPattern::Tuple { elements } => {
            for element in elements {
                result.extend(pattern_bindings(element));
            }
        }
        ProgramPattern::Wildcard | ProgramPattern::Unsupported { .. } => {}
    }
    result.sort();
    result.dedup();
    result
}

fn expression_sources(symbol: &str, expression: &ProgramExpression) -> Vec<FlowNode> {
    let mut result = BTreeSet::new();
    collect_expression_sources(symbol, expression, &mut result);
    result.into_iter().collect()
}

fn collect_expression_sources(
    symbol: &str,
    expression: &ProgramExpression,
    result: &mut BTreeSet<FlowNode>,
) {
    match expression {
        ProgramExpression::Binding { name } => {
            result.insert(FlowNode::new(symbol, "binding", name));
        }
        ProgramExpression::Field { base, field } => {
            collect_expression_sources(symbol, base, result);
            result.insert(FlowNode::new(symbol, "field_read", format!("?.{field}")));
        }
        ProgramExpression::Tuple { elements }
        | ProgramExpression::Construction {
            arguments: elements,
            ..
        } => {
            for element in elements {
                collect_expression_sources(symbol, element, result);
            }
        }
        ProgramExpression::Call { arguments, .. } => {
            for argument in arguments {
                collect_expression_sources(symbol, argument, result);
            }
        }
        ProgramExpression::MethodCall {
            receiver,
            arguments,
            ..
        } => {
            collect_expression_sources(symbol, receiver, result);
            for argument in arguments {
                collect_expression_sources(symbol, argument, result);
            }
        }
        ProgramExpression::PatternTest { value, .. }
        | ProgramExpression::Unary { value, .. }
        | ProgramExpression::Try { value }
        | ProgramExpression::Reference { value, .. } => {
            collect_expression_sources(symbol, value, result);
        }
        ProgramExpression::Binary { left, right, .. } => {
            collect_expression_sources(symbol, left, result);
            collect_expression_sources(symbol, right, result);
        }
        ProgramExpression::Boolean { .. }
        | ProgramExpression::Integer { .. }
        | ProgramExpression::Unit
        | ProgramExpression::Variant { .. }
        | ProgramExpression::Exceptional { .. }
        | ProgramExpression::StructuralEffect { .. }
        | ProgramExpression::Unsupported { .. } => {}
    }
}

fn propagate_edges(
    edges: &[FlowEdge],
    barriers: &BTreeSet<(FlowNode, String)>,
    facts: &mut BTreeMap<FlowNode, BTreeMap<String, BTreeSet<LabelFact>>>,
) -> bool {
    propagate_edges_using(edges, barriers, facts, None, &mut |facts, node, fact| {
        Ok(insert_fact(facts, node, fact))
    })
    .expect("unbounded legacy inserter cannot fail")
}

fn propagate_edges_using<I>(
    edges: &[FlowEdge],
    barriers: &BTreeSet<(FlowNode, String)>,
    facts: &mut BTreeMap<FlowNode, BTreeMap<String, BTreeSet<LabelFact>>>,
    qualities: Option<&BTreeMap<String, (bool, bool, bool)>>,
    insert: &mut I,
) -> Result<bool, InformationFlowAnalysisError>
where
    I: FnMut(
        &mut BTreeMap<FlowNode, BTreeMap<String, BTreeSet<LabelFact>>>,
        FlowNode,
        LabelFact,
    ) -> Result<bool, InformationFlowAnalysisError>,
{
    let snapshot = facts.clone();
    let mut changed = false;
    for edge in edges {
        let Some(by_facet) = snapshot.get(&edge.producer) else {
            continue;
        };
        for (facet, source_facts) in by_facet {
            if barriers.contains(&(edge.consumer.clone(), facet.clone())) {
                continue;
            }
            for source in source_facts {
                let mut propagated = source.clone();
                if let Some(qualities) = qualities {
                    let producer = qualities
                        .get(&edge.producer.symbol)
                        .copied()
                        .unwrap_or_default();
                    let consumer = qualities
                        .get(&edge.consumer.symbol)
                        .copied()
                        .unwrap_or_default();
                    let supported = producer.0
                        && (consumer.0 || (consumer.2 && edge.consumer.role == "parameter"))
                        && !edge.kind.starts_with("psm:field_");
                    propagated.supported_witness &= supported;
                    propagated.production_witness &= supported && producer.1 && consumer.1;
                }
                propagated.authority = FlowAuthority::ProvenPropagation;
                let kind = if edge.kind == "opaque_shared_call_context"
                    && source.authority == FlowAuthority::ContractSource
                {
                    "psm:returntoconsumer"
                } else {
                    &edge.kind
                };
                propagated.chain.push(format!(
                    "{}:{}:{}:{}",
                    kind, edge.path, edge.line, edge.column
                ));
                changed |= insert(facts, edge.consumer.clone(), propagated)?;
            }
        }
    }
    Ok(changed)
}

fn apply_trusted_transitions(
    contracts: &ResolvedFunctionContracts,
    facts: &mut BTreeMap<FlowNode, BTreeMap<String, BTreeSet<LabelFact>>>,
) -> bool {
    apply_trusted_transitions_using(contracts, facts, &mut |facts, node, fact| {
        Ok(insert_fact(facts, node, fact))
    })
    .expect("unbounded legacy inserter cannot fail")
}

fn apply_trusted_transitions_using<I>(
    contracts: &ResolvedFunctionContracts,
    facts: &mut BTreeMap<FlowNode, BTreeMap<String, BTreeSet<LabelFact>>>,
    insert: &mut I,
) -> Result<bool, InformationFlowAnalysisError>
where
    I: FnMut(
        &mut BTreeMap<FlowNode, BTreeMap<String, BTreeSet<LabelFact>>>,
        FlowNode,
        LabelFact,
    ) -> Result<bool, InformationFlowAnalysisError>,
{
    let snapshot = facts.clone();
    let mut changed = false;
    for contract in contracts.contracts() {
        let Some(flow) = contract.information_flow() else {
            continue;
        };
        for transform in flow.transforms() {
            let input = target_node(contract.symbol(), transform.input());
            let output = target_node(contract.symbol(), transform.output());
            let matching = snapshot
                .get(&input)
                .and_then(|by_facet| by_facet.get(transform.facet()))
                .into_iter()
                .flatten()
                .filter(|fact| fact.level == transform.from())
                .cloned()
                .collect::<Vec<_>>();
            for source in matching {
                let authority = match transform.kind() {
                    InformationFlowTransformKind::Endorsement => FlowAuthority::TrustedEndorsement,
                    InformationFlowTransformKind::Declassification => {
                        FlowAuthority::TrustedDeclassification
                    }
                };
                let mut chain = source.chain;
                chain.push(format!(
                    "trusted_{:?}:{}:{}->{}",
                    transform.kind(),
                    contract.symbol(),
                    transform.from(),
                    transform.to()
                ));
                changed |= insert(
                    facts,
                    output.clone(),
                    LabelFact {
                        supported_witness: false,
                        production_witness: false,
                        facet: transform.facet().into(),
                        level: transform.to().into(),
                        authority,
                        origin: source.origin,
                        chain,
                    },
                )?;
            }
        }
    }
    Ok(changed)
}

fn native_flow_site(
    site: &crate::program_semantics::native_graph::NativeGraphSpan,
) -> (&str, u32, u32) {
    // Physical positions are bounded by the verified source byte limit.
    (
        &site.path,
        u32::try_from(site.start_line).expect("verified line"),
        u32::try_from(site.start_byte_column).expect("verified column"),
    )
}

fn flow_site(provenance: &ProgramProvenance) -> (&str, u32, u32) {
    (
        provenance.path(),
        provenance.location().line(),
        provenance.location().column(),
    )
}

// A known label on a local before an opaque write cannot close a
// return obligation. Propagate that uncertainty through static callers,
// without inventing an alias edge or erasing an independent contradiction.
fn unresolved_returns(
    psm: &ProgramSemanticModel,
    state_effect: &StateEffectAnalysisEvaluation,
    mut pending: Vec<String>,
) -> BTreeSet<String> {
    pending.extend(
        state_effect
            .model()
            .summaries()
            .iter()
            .filter(|s| s.has_unresolved_write())
            .map(|s| s.symbol().to_owned()),
    );
    let mut reached = BTreeSet::new();
    if pending.is_empty() {
        return reached;
    }
    let mut callers = BTreeMap::<&str, Vec<&str>>::new();
    for call in psm.calls() {
        if let Some(callee) = call.callee() {
            callers.entry(callee).or_default().push(call.caller());
        }
    }
    for graph in psm.native_graphs().into_iter().flatten() {
        for call in graph.effect_calls().filter(|call| call.transfers_boolean()) {
            if let Some(target) = call.callee.as_deref() {
                callers.entry(target).or_default().push(&call.caller);
            }
        }
    }
    while let Some(id) = pending.pop() {
        if !reached.contains(&id) {
            if let Some(sites) = callers.get(id.as_str()) {
                pending.extend(sites.iter().map(|s| (*s).to_owned()));
            }
            reached.insert(id);
        }
    }
    reached
}

fn check_sinks(
    psm: &ProgramSemanticModel,
    policy: &InformationFlowPolicy,
    contracts: &ResolvedFunctionContracts,
    facts: &BTreeMap<FlowNode, BTreeMap<String, BTreeSet<LabelFact>>>,
    uncertain_returns: &BTreeSet<String>,
    incomplete: &mut BTreeSet<String>,
) -> (Vec<InformationFlowViolation>, usize, usize, usize) {
    let symbols = psm
        .symbols()
        .iter()
        .map(|symbol| (symbol.id(), flow_site(symbol.provenance())))
        .chain(
            psm.native_graphs()
                .into_iter()
                .flatten()
                .flat_map(|graph| &graph.symbols)
                .map(|symbol| (symbol.id.as_str(), native_flow_site(&symbol.declaration))),
        )
        .collect::<BTreeMap<_, _>>();
    let mut violations = Vec::new();
    let mut checks = 0;
    let mut unknown = 0;
    let mut declared = 0;
    for contract in contracts.contracts() {
        let Some(flow) = contract.information_flow() else {
            continue;
        };
        for requirement in flow.requires() {
            declared += 1;
            let node = target_node(contract.symbol(), requirement.target());
            let Some(label_facts) = facts
                .get(&node)
                .and_then(|by_facet| by_facet.get(requirement.facet()))
            else {
                incomplete.insert(contract.symbol().into());
                unknown += 1;
                continue;
            };
            let facet = policy
                .facet(requirement.facet())
                .expect("contract policy was validated");
            let minimum = requirement
                .minimum()
                .and_then(|level| facet.index_of(level));
            let maximum = requirement
                .maximum()
                .and_then(|level| facet.index_of(level));
            let contradicting = label_facts
                .iter()
                .filter(|fact| {
                    let index = facet
                        .index_of(&fact.level)
                        .expect("label level was validated");
                    minimum.is_some_and(|bound| index < bound)
                        || maximum.is_some_and(|bound| index > bound)
                })
                .cloned()
                .collect::<Vec<_>>();
            if contradicting.is_empty()
                && matches!(requirement.target(), InformationFlowTarget::Return)
                && uncertain_returns.contains(contract.symbol())
            {
                incomplete.insert(contract.symbol().into());
                unknown += 1;
                continue;
            }
            checks += 1;
            if contradicting.is_empty() {
                continue;
            }
            let provenance = symbols[contract.symbol()];
            let required = requirement.minimum().map_or_else(
                || format!("<= {}", requirement.maximum().unwrap_or("?")),
                |value| format!(">= {value}"),
            );
            violations.push(information_flow_violation(
                contract.symbol(),
                requirement.facet(),
                &requirement.target().identity(),
                &required,
                &contradicting,
                provenance,
            ));
        }
    }
    (violations, checks, unknown, declared)
}

#[derive(Serialize)]
struct InformationFlowViolationIdentity<'a> {
    symbol: &'a str,
    facet: &'a str,
    target: &'a str,
    required: &'a str,
    levels: &'a [String],
}

fn information_flow_violation(
    symbol: &str,
    facet: &str,
    target: &str,
    required: &str,
    contradicting: &[LabelFact],
    (path, line, column): (&str, u32, u32),
) -> InformationFlowViolation {
    let levels = contradicting
        .iter()
        .map(|fact| fact.level.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    let chain = contradicting
        .iter()
        .flat_map(|fact| fact.chain.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    let message = format!(
        "information flow into `{symbol}` `{target}` carries `{facet}` levels [{}] but requires {required}",
        levels.join(", ")
    );
    let id = format!(
        "information_flow_violation:sha256:{:x}",
        Sha256::digest(
            serde_json::to_vec(&InformationFlowViolationIdentity {
                symbol,
                facet,
                target,
                required,
                levels: &levels,
            })
            .expect("violation identity serializes")
        )
    );
    InformationFlowViolation {
        id,
        symbol: symbol.into(),
        facet: facet.into(),
        sink_target: target.into(),
        required: required.into(),
        contradicting_levels: levels,
        source_chain: chain,
        message,
        path: path.into(),
        line,
        column,
        advisory: false,
    }
}

fn transition_descriptions(flow: Option<&FunctionInformationFlow>) -> Vec<String> {
    flow.into_iter()
        .flat_map(FunctionInformationFlow::transforms)
        .map(|transform| {
            format!(
                "{:?}:{}:{}->{}",
                transform.kind(),
                transform.facet(),
                transform.from(),
                transform.to()
            )
        })
        .collect()
}

fn exact_return_witness(
    facts: &BTreeMap<FlowNode, BTreeMap<String, BTreeSet<LabelFact>>>,
    symbol: &str,
    facet: &str,
    level: &str,
    origin: &str,
) -> bool {
    let Some(labels) = facts
        .get(&FlowNode::new(symbol, "return", "return"))
        .and_then(|facets| facets.get(facet))
    else {
        return false;
    };
    labels.len() == 1
        && labels.iter().all(|fact| {
            fact.production_witness
                && fact.supported_witness
                && fact.level == level
                && fact.origin == origin
                && matches!(
                    fact.authority,
                    FlowAuthority::ContractSource | FlowAuthority::ProvenPropagation
                )
        })
}

// Only explicit return movements are eligible. A label on a wrapper cannot
// replace the source classification of the value actually returned.
fn native_return_sinks_closed(
    psm: &ProgramSemanticModel,
    contracts: &ResolvedFunctionContracts,
    facts: &BTreeMap<FlowNode, BTreeMap<String, BTreeSet<LabelFact>>>,
) -> bool {
    let Some([graph]) = psm.native_graphs() else {
        return false;
    };
    // A closed constant write consumes no explicit label and returns no
    // value. Any read, other state access, or call through it stays open.
    let stores = graph.receiver_store_bodies().collect::<BTreeSet<_>>();
    if graph.language != "go"
        || graph
            .state_accesses
            .iter()
            .any(|a| !stores.contains(a.symbol.as_str()) || a.read || a.exit_bool.is_none())
    {
        return false;
    }
    let symbols = graph
        .symbols
        .iter()
        .filter(|s| s.test_source_ref.is_none() && !stores.contains(s.id.as_str()))
        .map(|s| (s.id.as_str(), s))
        .collect::<BTreeMap<_, _>>();
    let mut transfers = BTreeMap::new();
    for call in graph
        .effect_calls()
        .filter(|c| symbols.contains_key(c.caller.as_str()))
    {
        let Some(target) = call.callee.as_deref() else {
            return false;
        };
        if !call.transfers_boolean()
            || call.activation != "ORDINARY"
            || transfers
                .insert(call.caller.as_str(), (target, call.negates_result))
                .is_some()
        {
            return false;
        }
    }
    let mut covered = BTreeSet::new();
    for contract in contracts.contracts() {
        let Some(flow) = contract.information_flow() else {
            continue;
        };
        // A Rust declaration alone cannot defeat a closed native return.
        // Every authored flow (including a source-only declaration) must
        // still belong to this graph. No transfer across graphs is inferred.
        if contract.native_subject.is_none() {
            return false;
        }
        let Some(sink) = symbols.get(contract.symbol()) else {
            return false;
        };
        if !flow.ensures().is_empty() || !flow.transforms().is_empty() {
            return false;
        }
        if flow.requires().is_empty() {
            continue;
        }
        let (chain, _) = sink.boolean_return_chain(&symbols, &transfers, 16);
        let Some(source) = chain.last() else {
            return false;
        };
        if !source.effect_free_body
            || source.constant_bool_return.is_none()
            || transfers.contains_key(source.id.as_str())
            || chain
                .iter()
                .any(|s| !s.has_body || s.signature.as_deref() != Some("func() bool"))
        {
            return false;
        }
        let Some(classification) = contracts
            .get(&source.id)
            .and_then(FunctionContract::information_flow)
        else {
            return false;
        };
        let origin = format!("{}:{}", source.id, InformationFlowTarget::Return.identity());
        for bound in flow.requires() {
            if !matches!(bound.target(), InformationFlowTarget::Return)
                || !classification.sources().iter().any(|label| {
                    label.facet() == bound.facet()
                        && matches!(label.target(), InformationFlowTarget::Return)
                        && chain.iter().all(|s| {
                            exact_return_witness(
                                facts,
                                &s.id,
                                bound.facet(),
                                label.level(),
                                &origin,
                            )
                        })
                })
            {
                return false;
            }
        }
        covered.extend(chain.iter().map(|s| s.id.as_str()));
    }
    !covered.is_empty() && covered.len() == symbols.len()
}

fn flow_uncertainty(
    native: Option<bool>,
    incomplete: bool,
    has_unknown_calls: bool,
) -> Vec<String> {
    if let Some(possible) = native {
        if possible {
            vec!["native_possible_return_flow".into()]
        } else {
            vec!["native_flow_only_exact_return_transfers".into()]
        }
    } else if incomplete {
        let mut reasons = vec!["incomplete_sink_flow".into()];
        if has_unknown_calls {
            reasons.push("opaque_or_unresolved_call_flow".into());
        }
        reasons
    } else if has_unknown_calls {
        vec!["opaque_or_unresolved_call_flow".into()]
    } else {
        Vec::new()
    }
}

fn summaries(
    psm: &ProgramSemanticModel,
    contracts: &ResolvedFunctionContracts,
    facts: &BTreeMap<FlowNode, BTreeMap<String, BTreeSet<LabelFact>>>,
    violations: &[InformationFlowViolation],
    field_edge_count: usize,
    native_sinks_proven: bool,
    (incomplete, possible_returns): (&BTreeSet<String>, &BTreeSet<&str>),
) -> Vec<InformationFlowSummary> {
    let mut result = psm
        .symbols()
        .iter()
        .map(|symbol| (symbol.id(), Some(symbol)))
        .chain(
            psm.native_graphs()
                .into_iter()
                .flatten()
                .flat_map(|graph| &graph.symbols)
                .map(|symbol| (symbol.id.as_str(), None)),
        )
        .map(|(id, symbol)| {
            let flow = contracts
                .get(id)
                .and_then(FunctionContract::information_flow);
            let return_labels = facts
                .get(&FlowNode::new(id, "return", "return"))
                .into_iter()
                .flat_map(BTreeMap::values)
                .flatten()
                .cloned()
                .collect();
            let sources = flow
                .into_iter()
                .flat_map(FunctionInformationFlow::sources)
                .map(|source| {
                    format!(
                        "{}:{}={}",
                        source.target().identity(),
                        source.facet(),
                        source.level()
                    )
                })
                .collect();
            let sinks = flow
                .into_iter()
                .flat_map(FunctionInformationFlow::requires)
                .map(|requirement| {
                    format!(
                        "{}:{}",
                        requirement.target().identity(),
                        requirement.facet()
                    )
                })
                .collect::<Vec<_>>();
            let trusted_transitions = transition_descriptions(flow);
            let has_unknown_calls = symbol.is_none_or(|s| symbol_has_unknown_calls(psm, s));
            let sink_verification = if violations.iter().any(|item| item.symbol == id) {
                InformationFlowCoverage::Partial
            } else if sinks.is_empty()
                || incomplete.contains(id)
                || (symbol.is_none() && !native_sinks_proven)
            {
                InformationFlowCoverage::Unknown
            } else {
                InformationFlowCoverage::Proven
            };
            InformationFlowSummary {
                symbol: id.into(),
                sources,
                sinks,
                return_labels,
                field_flows: symbol
                    .map(|s| symbol_field_flows(psm, s, field_edge_count))
                    .unwrap_or_default(),
                trusted_transitions,
                uncertainty: flow_uncertainty(
                    symbol.is_none().then(|| possible_returns.contains(id)),
                    incomplete.contains(id),
                    has_unknown_calls,
                ),
                explicit_value_propagation: if symbol.is_some() && !incomplete.contains(id) {
                    InformationFlowCoverage::Proven
                } else {
                    InformationFlowCoverage::Partial
                },
                field_propagation: if psm.state_reads().iter().any(|read| read.symbol() == id) {
                    InformationFlowCoverage::Partial
                } else {
                    InformationFlowCoverage::Unknown
                },
                interprocedural_propagation: if has_unknown_calls {
                    InformationFlowCoverage::Partial
                } else {
                    InformationFlowCoverage::Proven
                },
                sink_verification,
            }
        })
        .collect::<Vec<_>>();
    result.sort_by(|left, right| left.symbol.cmp(&right.symbol));
    result
}

fn symbol_has_unknown_calls(psm: &ProgramSemanticModel, symbol: &ExecutableSymbol) -> bool {
    psm.calls()
        .iter()
        .any(|call| call.caller() == symbol.id() && call.callee().is_none())
}

fn symbol_field_flows(
    psm: &ProgramSemanticModel,
    symbol: &ExecutableSymbol,
    field_edge_count: usize,
) -> Vec<String> {
    if field_edge_count == 0 {
        return Vec::new();
    }
    psm.state_reads()
        .iter()
        .filter(|read| read.symbol() == symbol.id())
        .filter_map(|read| read.place().field_name().map(str::to_owned))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn trusted_transition_diagnostic(
    contract: &FunctionContract,
    transform: &crate::semantic_analysis::InformationFlowTransform,
) -> TrustedTransitionDiagnostic {
    #[derive(Serialize)]
    struct Identity<'a> {
        kind: InformationFlowTransformKind,
        symbol: &'a str,
        facet: &'a str,
        from: &'a str,
        to: &'a str,
    }
    let identity = Identity {
        kind: transform.kind(),
        symbol: contract.symbol(),
        facet: transform.facet(),
        from: transform.from(),
        to: transform.to(),
    };
    TrustedTransitionDiagnostic {
        kind: transform.kind(),
        symbol: contract.symbol().into(),
        facet: transform.facet().into(),
        from: transform.from().into(),
        to: transform.to().into(),
        input: transform.input().identity(),
        output: transform.output().identity(),
        contract_provenance: format!("function_contract:{}", contract.symbol()),
        fingerprint: format!(
            "sha256:{:x}",
            Sha256::digest(serde_json::to_vec(&identity).expect("diagnostic identity serializes"))
        ),
    }
}

fn finding(
    violation: &InformationFlowViolation,
    edition: &str,
    native: Option<(&(String, String), &str)>,
) -> Result<CanonicalFinding, FindingError> {
    let definition = RuleFindingDefinition::new(
        PROGRAM_INFOFLOW_RULE_ID,
        3,
        FindingCategory::Security,
        "Preserve the incoming classification, satisfy the sink constraint, or declare and review an explicit truthful endorsement/declassification boundary.",
    )?;
    let location = FindingLocation::at_path(&violation.path)?
        .with_span(SourceSpan::new(
            violation.line.max(1),
            violation.column.max(1),
            violation.line.max(1),
            violation.column.max(1),
        )?)
        .with_symbol(&violation.symbol)?;
    let occurrence = if let Some(((owner, reference), _)) = native {
        let material = serde_json::to_vec(&(
            reference,
            &violation.facet,
            &violation.sink_target,
            &violation.required,
            &violation.contradicting_levels,
        ))
        .map_err(FindingError::Serialization)?;
        FindingOccurrence::new(vec![owner.clone()], location, &violation.message)?
            .with_discriminator(format!(
                "FORBIDDEN_FLOW:v1:sha256:{:x}",
                Sha256::digest(material)
            ))?
    } else {
        FindingOccurrence::new(Vec::new(), location, &violation.message)?
    };
    let result = CanonicalFinding::failure(
        definition,
        occurrence,
        EvaluatorProvenance::new(
            INFORMATION_FLOW_ANALYZER_ID,
            native.map_or(INFORMATION_FLOW_ANALYSIS_VERSION, |(_, version)| version),
        )?,
        edition,
    )?;
    if violation.advisory {
        result.with_advisory_enforcement("FLOW_EXECUTION_PROVENANCE_UNCERTAIN_OR_TEST_ONLY")
    } else {
        Ok(result)
    }
}

/// Explains why information-flow analysis could not be constructed.
#[derive(Debug)]
pub enum InformationFlowAnalysisError {
    /// Exact operation or context binding failed.
    OperationBinding(String),
    /// One Function Contract references an unknown project facet.
    UnknownFacet {
        /// Contracted symbol.
        symbol: String,
        /// Unknown facet.
        facet: String,
    },
    /// One Function Contract references an unknown project level.
    UnknownLevel {
        /// Contracted symbol.
        symbol: String,
        /// Facet identity.
        facet: String,
        /// Unknown level.
        level: String,
    },
    /// A trusted transition does not move in the direction authorized by its kind.
    InvalidTrustedTransition {
        /// Contracted symbol.
        symbol: String,
        /// Facet identity.
        facet: String,
        /// Input level.
        from: String,
        /// Output level.
        to: String,
    },
    /// Canonical JSON serialization failed.
    Serialization(serde_json::Error),
    /// Normalized finding construction failed.
    Finding(FindingError),
}

impl Display for InformationFlowAnalysisError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::OperationBinding(reason) => write!(
                formatter,
                "information-flow operation binding failed: {reason}"
            ),
            Self::UnknownFacet { symbol, facet } => {
                write!(
                    formatter,
                    "Function Contract `{symbol}` references unknown facet `{facet}`"
                )
            }
            Self::UnknownLevel {
                symbol,
                facet,
                level,
            } => write!(
                formatter,
                "Function Contract `{symbol}` references unknown `{facet}` level `{level}`"
            ),
            Self::InvalidTrustedTransition {
                symbol,
                facet,
                from,
                to,
            } => write!(
                formatter,
                "Function Contract `{symbol}` declares invalid trusted transition `{facet}` `{from}` -> `{to}`"
            ),
            Self::Serialization(error) => {
                write!(formatter, "information-flow serialization failed: {error}")
            }
            Self::Finding(error) => write!(formatter, "information-flow finding failed: {error}"),
        }
    }
}

impl Error for InformationFlowAnalysisError {}
impl From<serde_json::Error> for InformationFlowAnalysisError {
    fn from(value: serde_json::Error) -> Self {
        Self::Serialization(value)
    }
}
impl From<FindingError> for InformationFlowAnalysisError {
    fn from(value: FindingError) -> Self {
        Self::Finding(value)
    }
}
