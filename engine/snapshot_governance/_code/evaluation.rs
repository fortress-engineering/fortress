//! Truthful evaluation of implemented Snapshot Governance rules.
//!
//! The engine walks the exact loaded standard bundle, invokes only registered
//! native evaluators, normalizes violations, and reports unsupported rules
//! explicitly. Absence of an evaluator never becomes a pass.

use std::error::Error;
use std::fmt::{self, Display, Formatter};

use serde::Serialize;

use crate::architecture::{ARCH_DEPENDENCY_RULE_ID, ArchitectureManifest};
use crate::architecture_realization::{ARCH_REALIZATION_RULE_ID, ArchitectureRealization};
use crate::behavioral_realization::{
    BEHAVIOR_BYPASS_RULE_ID, BEHAVIOR_REALIZATION_RULE_ID, BehavioralRealizationEvaluation,
};
use crate::behavioral_semantics::{BEHAVIOR_FLOW_RULE_ID, BehavioralSemanticsEvaluation};
use crate::contract::{CONTRACT_COHERENCY_RULE_ID, ContractCoherencyEvaluation};
use crate::documentation::{DocumentationConformanceReport, REPO_DOCS_RULE_ID};
use crate::environmental_semantics::{
    EnvironmentalAnalysisEvaluation, PROGRAM_ENVIRONMENT_RULE_ID, PROGRAM_RECOVERY_RULE_ID,
    PROGRAM_RETRY_RULE_ID,
};
use crate::finding::{CanonicalFinding, FindingError};
use crate::information_flow::{InformationFlowEvaluation, PROGRAM_INFOFLOW_RULE_ID};
use crate::ownership::{ARCH_OWNERSHIP_RULE_ID, evaluate_file_ownership};
use crate::placement::{ContentAssessment, REPO_MODULE_RULE_ID, evaluate_module_grammar};
use crate::profile::ResolvedProfiles;
use crate::program_semantics::native_graph::NativeLanguageGraph;
use crate::reference_resolution::{REPO_REFERENCE_RULE_ID, ReferenceResolutionEvaluation};
use crate::rust_test_analyzer::RustTestObservation;
use crate::semantic_analysis::{PROGRAM_DOMAIN_RULE_ID, SemanticAnalysisEvaluation};
use crate::semantic_conformance::{ARCH_SEMANTIC_RULE_ID, SemanticConformanceEvaluation};
use crate::snapshot::RepositorySnapshot;
use crate::source_architecture::{
    ArchetypeResolution, GO_SOURCE_PROFILE_ID, RegionCoverage, SOURCE_ARTIFACT_RULE_ID,
    SOURCE_PROFILE_RULE_ID, SourceArchitectureEvaluation,
};
use crate::standard::StandardBundle;
use crate::state_effect_analysis::{
    PROGRAM_EFFECT_RULE_ID, PROGRAM_STATE_RULE_ID, StateEffectAnalysisEvaluation,
};
use crate::testing_boundary::{TEST_BOUNDARY_RULE_ID, evaluate_testing_boundaries_from_ccg};
use crate::traceability::{
    TEST_TRACEABILITY_RULE_ID, evaluate_ccg_test_traceability_from_ccg,
    missing_test_identity_findings,
};

const STABLE_ID_RULE_ID: &str = "STD-ID-001";
const QUALIFIED_GO_SOURCE_PROFILE_VERSION: &str = "0.2.0";

/// Truthful execution result for one applicable standard rule.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RuleExecutionState {
    /// A registered evaluator ran and produced no violation.
    Passed,
    /// A registered evaluator ran and produced one or more violations.
    Failed,
    /// No Snapshot Governance evaluator is implemented for this rule.
    Unsupported,
    /// The rule has no governed subject in the evaluated snapshot.
    NotApplicable,
}

/// Deterministic execution record for one standard rule.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RuleExecution {
    rule_id: String,
    state: RuleExecutionState,
    applicable: bool,
    applicability_reason: Option<String>,
    findings: usize,
    detail: String,
}

impl RuleExecution {
    /// Returns the stable rule identity.
    #[must_use]
    pub fn rule_id(&self) -> &str {
        &self.rule_id
    }

    /// Returns the truthful evaluator state.
    #[must_use]
    pub const fn state(&self) -> RuleExecutionState {
        self.state
    }

    /// Returns whether the current engine treated the rule as applicable.
    #[must_use]
    pub const fn applicable(&self) -> bool {
        self.applicable
    }

    /// Returns the stable reason a rule does not apply, when known.
    #[must_use]
    pub fn applicability_reason(&self) -> Option<&str> {
        self.applicability_reason.as_deref()
    }

    /// Returns the number of normalized findings produced.
    #[must_use]
    pub const fn finding_count(&self) -> usize {
        self.findings
    }

    /// Returns the truthful evaluator detail, including explicit unsupported semantics.
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

/// Deterministic aggregate of rule executions and normalized findings.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SnapshotEvaluation {
    standard_edition: String,
    #[serde(skip)]
    content: Option<ContentAssessment>,
    snapshot_fingerprint: String,
    rules: Vec<RuleExecution>,
    findings: Vec<CanonicalFinding>,
}

impl SnapshotEvaluation {
    /// Exact assessed content retained for certification without a second classification.
    #[must_use]
    pub const fn content(&self) -> Option<&ContentAssessment> {
        self.content.as_ref()
    }

    /// Returns the exact evaluated standard edition.
    #[must_use]
    pub fn standard_edition(&self) -> &str {
        &self.standard_edition
    }

    /// Returns the exact evaluated snapshot identity.
    #[must_use]
    pub fn snapshot_fingerprint(&self) -> &str {
        &self.snapshot_fingerprint
    }

    /// Returns execution records sorted by stable rule identity.
    #[must_use]
    pub fn rules(&self) -> &[RuleExecution] {
        &self.rules
    }

    /// Returns canonical findings in global deterministic order.
    #[must_use]
    pub fn findings(&self) -> &[CanonicalFinding] {
        &self.findings
    }

    /// Returns the number of actually evaluated rules.
    #[must_use]
    pub fn evaluated_count(&self) -> usize {
        self.rules
            .iter()
            .filter(|execution| {
                execution.applicable
                    && matches!(
                        execution.state,
                        RuleExecutionState::Passed | RuleExecutionState::Failed
                    )
            })
            .count()
    }

    /// Returns the number of evaluated rules without violations.
    #[must_use]
    pub fn passed_count(&self) -> usize {
        self.rules
            .iter()
            .filter(|execution| {
                execution.applicable && execution.state == RuleExecutionState::Passed
            })
            .count()
    }

    /// Returns the number of evaluated rules with violations.
    #[must_use]
    pub fn failed_count(&self) -> usize {
        self.rules
            .iter()
            .filter(|execution| {
                execution.applicable && execution.state == RuleExecutionState::Failed
            })
            .count()
    }

    /// Returns the number of applicable rules lacking an evaluator.
    #[must_use]
    pub fn unsupported_count(&self) -> usize {
        self.rules
            .iter()
            .filter(|execution| {
                execution.applicable && execution.state == RuleExecutionState::Unsupported
            })
            .count()
    }

    /// Returns the number of rules without a governed subject.
    #[must_use]
    pub fn not_applicable_count(&self) -> usize {
        self.rules
            .iter()
            .filter(|execution| execution.state == RuleExecutionState::NotApplicable)
            .count()
    }
}

/// Registry and dispatcher for implemented provider-independent snapshot rules.
#[derive(Clone, Copy, Debug, Default)]
pub struct SnapshotRuleEngine;

#[derive(Debug)]
pub(crate) struct CommandScope<'a> {
    binding: &'a str,
    separate_rules: std::collections::BTreeSet<&'static str>,
}

impl CommandScope<'_> {
    fn separate(&self, rule: &str) -> bool {
        self.separate_rules.contains(rule)
    }

    fn scope_detail(&self, rule: &str) -> Option<&'static str> {
        if !self.separate(rule) {
            return None;
        }
        Some(match rule {
            ARCH_SEMANTIC_RULE_ID => {
                "Command owners have no effective semantic policy. Command effects remain unassessed."
            }
            PROGRAM_ENVIRONMENT_RULE_ID | PROGRAM_RETRY_RULE_ID | PROGRAM_RECOVERY_RULE_ID => {
                "Declared operations and terminal continuations resolve to separate Rust boundaries. Command environment behavior remains unassessed."
            }
            BEHAVIOR_REALIZATION_RULE_ID | BEHAVIOR_BYPASS_RULE_ID => {
                "All opted-in checkpoint anchors resolve to separate Rust bodies. Command behavior remains unassessed."
            }
            _ => {
                "Declared constraints resolve to separate Rust definitions. Command state and effects remain unassessed."
            }
        })
    }
}

/// Complete snapshot-bound evidence supplied to all implemented rule families.
#[derive(Clone, Copy, Debug)]
pub struct CompleteEvaluationInputs<'a> {
    rust_test_observations: Option<&'a [RustTestObservation]>,
    documentation: &'a DocumentationConformanceReport,
    contract_coherency: &'a ContractCoherencyEvaluation,
    architecture_realization: &'a ArchitectureRealization,
    behavioral_semantics: &'a BehavioralSemanticsEvaluation,
    behavioral_realization: Option<&'a BehavioralRealizationEvaluation>,
    semantic_analysis: Option<&'a SemanticAnalysisEvaluation>,
    state_effect_analysis: Option<&'a StateEffectAnalysisEvaluation>,
    semantic_conformance: Option<&'a SemanticConformanceEvaluation>,
    information_flow_analysis: Option<&'a InformationFlowEvaluation>,
    environmental_analysis: Option<&'a EnvironmentalAnalysisEvaluation>,
    reference_resolution: &'a ReferenceResolutionEvaluation,
    source_architecture: &'a SourceArchitectureEvaluation,
    command_binding: Option<&'a CommandScope<'a>>,
    go_workspace_receipt_v8: bool,
    observed_files: Option<&'a std::collections::BTreeMap<String, Vec<u8>>>,
    go_graph: Option<&'a NativeLanguageGraph>,
}

/// Program-analysis evidence grouped as one semantic layer for rule evaluation.
#[derive(Clone, Copy, Debug)]
pub struct ProgramEvaluationInputs<'a> {
    semantic: Option<&'a SemanticAnalysisEvaluation>,
    state_effect: Option<&'a StateEffectAnalysisEvaluation>,
    semantic_conformance: Option<&'a SemanticConformanceEvaluation>,
    information_flow: Option<&'a InformationFlowEvaluation>,
    environmental: Option<&'a EnvironmentalAnalysisEvaluation>,
}

/// Repository- and architecture-level evidence grouped for rule evaluation.
#[derive(Clone, Copy, Debug)]
pub struct RepositoryEvaluationInputs<'a> {
    documentation: &'a DocumentationConformanceReport,
    contract_coherency: &'a ContractCoherencyEvaluation,
    architecture_realization: &'a ArchitectureRealization,
    behavioral_semantics: &'a BehavioralSemanticsEvaluation,
    behavioral_realization: Option<&'a BehavioralRealizationEvaluation>,
    reference_resolution: &'a ReferenceResolutionEvaluation,
    source_architecture: &'a SourceArchitectureEvaluation,
}

impl<'a> RepositoryEvaluationInputs<'a> {
    /// Groups repository, architecture, and behavioral evaluator inputs.
    #[must_use]
    pub const fn new(
        documentation: &'a DocumentationConformanceReport,
        contract_coherency: &'a ContractCoherencyEvaluation,
        architecture_realization: &'a ArchitectureRealization,
        behavioral_semantics: &'a BehavioralSemanticsEvaluation,
        behavioral_realization: Option<&'a BehavioralRealizationEvaluation>,
        reference_resolution: &'a ReferenceResolutionEvaluation,
        source_architecture: &'a SourceArchitectureEvaluation,
    ) -> Self {
        Self {
            documentation,
            contract_coherency,
            architecture_realization,
            behavioral_semantics,
            behavioral_realization,
            reference_resolution,
            source_architecture,
        }
    }
}

impl<'a> ProgramEvaluationInputs<'a> {
    /// Groups the progressively derived program-analysis models.
    #[must_use]
    pub const fn new(
        semantic_analysis: Option<&'a SemanticAnalysisEvaluation>,
        state_effect_analysis: Option<&'a StateEffectAnalysisEvaluation>,
        information_flow_analysis: Option<&'a InformationFlowEvaluation>,
        environmental_analysis: Option<&'a EnvironmentalAnalysisEvaluation>,
        semantic_conformance: Option<&'a SemanticConformanceEvaluation>,
    ) -> Self {
        Self {
            semantic: semantic_analysis,
            state_effect: state_effect_analysis,
            information_flow: information_flow_analysis,
            environmental: environmental_analysis,
            semantic_conformance,
        }
    }
}

impl<'a> CompleteEvaluationInputs<'a> {
    /// Groups the current complete evaluator inputs without creating another authority.
    #[must_use]
    pub const fn new(
        repository: RepositoryEvaluationInputs<'a>,
        program_analysis: ProgramEvaluationInputs<'a>,
    ) -> Self {
        Self {
            rust_test_observations: None,
            documentation: repository.documentation,
            contract_coherency: repository.contract_coherency,
            architecture_realization: repository.architecture_realization,
            behavioral_semantics: repository.behavioral_semantics,
            behavioral_realization: repository.behavioral_realization,
            semantic_analysis: program_analysis.semantic,
            state_effect_analysis: program_analysis.state_effect,
            semantic_conformance: program_analysis.semantic_conformance,
            information_flow_analysis: program_analysis.information_flow,
            environmental_analysis: program_analysis.environmental,
            reference_resolution: repository.reference_resolution,
            source_architecture: repository.source_architecture,
            command_binding: None,
            go_workspace_receipt_v8: false,
            observed_files: None,
            go_graph: None,
        }
    }

    /// Uses a Go CCG test frontend without supplying fabricated Rust Test facts.
    /// Other language-specific rule inputs remain independently required.
    #[must_use]
    pub const fn for_go(
        repository: RepositoryEvaluationInputs<'a>,
        program_analysis: ProgramEvaluationInputs<'a>,
    ) -> Self {
        Self {
            rust_test_observations: None,
            documentation: repository.documentation,
            contract_coherency: repository.contract_coherency,
            architecture_realization: repository.architecture_realization,
            behavioral_semantics: repository.behavioral_semantics,
            behavioral_realization: repository.behavioral_realization,
            semantic_analysis: program_analysis.semantic,
            state_effect_analysis: program_analysis.state_effect,
            semantic_conformance: program_analysis.semantic_conformance,
            information_flow_analysis: program_analysis.information_flow,
            environmental_analysis: program_analysis.environmental,
            reference_resolution: repository.reference_resolution,
            source_architecture: repository.source_architecture,
            command_binding: None,
            go_workspace_receipt_v8: false,
            observed_files: None,
            go_graph: None,
        }
    }

    pub(crate) fn with_observed_files(
        mut self,
        files: &'a std::collections::BTreeMap<String, Vec<u8>>,
    ) -> Self {
        self.observed_files = Some(files);
        self
    }

    pub(crate) fn with_go_workspace(
        mut self,
        receipt: Option<&crate::go_observation::GoNativeWorkspaceObservation>,
        program: Option<&'a crate::program_semantics::ProgramSemanticModel>,
    ) -> Self {
        if let Some(receipt) = receipt {
            self.go_workspace_receipt_v8 = matches!(receipt.schema_version(), 8 | 9);
            self.go_graph = program.and_then(|psm| match psm.native_graphs()? {
                [graph] if receipt.binds_closed_graph(graph) => Some(graph),
                _ => None,
            });
        }
        self
    }

    pub(crate) const fn with_command_binding(
        mut self,
        scope: Option<&'a CommandScope<'a>>,
    ) -> Self {
        self.command_binding = scope;
        self
    }

    pub(crate) fn command_scope(
        &self,
        binding: Option<&'a str>,
        sources: &[crate::implementation_observation::SourceOwnership],
        program: &crate::program_semantics::ProgramSemanticModel,
        contracts: &crate::semantic_analysis::ResolvedFunctionContracts,
        states: &crate::state_effect_analysis::ResolvedStateContracts,
        behavior: &crate::behavioral_realization::ResolvedBehaviorRealizationContracts,
    ) -> Option<CommandScope<'a>> {
        let binding = binding?;
        let owners = sources
            .iter()
            .map(crate::implementation_observation::SourceOwnership::owner)
            .collect::<std::collections::BTreeSet<_>>();
        let index = program.symbol_reference_index();
        let separate_body = |id: &str| {
            let Ok(Some(reference)) = index.resolve(id) else {
                return false;
            };
            let symbol = reference.symbol();
            symbol.has_body()
                && symbol.source_path().strip_suffix(".rs").is_some()
                && !owners.contains(symbol.fortress_module())
        };
        let separate_functions = !owners.is_empty()
            && contracts.contracts().next().is_some()
            && contracts
                .contracts()
                .all(|function| separate_body(function.symbol()));
        let outside_effect =
            separate_functions && contracts.contracts().any(|f| f.effects().is_some());
        let outside_state = separate_functions
            && contracts
                .contracts()
                .any(|f| !f.state_requires().is_empty() || !f.state_ensures().is_empty())
            && states.types().next().is_some()
            && states.types().all(|state| {
                program.nominal_types().iter().any(|ty| {
                    ty.id() == state.nominal_type()
                        && ty.provenance().path().strip_suffix(".rs").is_some()
                        && !owners.contains(ty.fortress_module())
                })
            });
        let outside_behavior = !owners.is_empty()
            && !behavior.features().is_empty()
            && self.behavioral_realization.is_some_and(|result| {
                let graph = result.graph();
                graph.bounded_analysis().is_none()
                    && behavior.features().iter().all(|feature| {
                        graph.flows().iter().any(|flow| flow.feature() == feature)
                            && behavior
                                .checkpoints()
                                .iter()
                                .any(|c| c.feature() == feature)
                    })
            })
            && behavior.checkpoints().iter().all(|checkpoint| {
                !checkpoint.anchors().is_empty()
                    && checkpoint
                        .anchors()
                        .iter()
                        .all(|anchor| anchor.symbol().is_some_and(separate_body))
            });
        let outside_policy = !owners.is_empty()
            && self.semantic_conformance.is_some_and(|evaluation| {
                let model = evaluation.model();
                let summary = model.summary();
                summary.deny_claims_passed() > 0
                    && summary.deny_claims_passed() == summary.evaluative_deny_claims()
                    && owners.iter().all(|id| {
                        model.module(id).is_some_and(|module| {
                            module.policy_state() == "UNDECLARED"
                                && module.effective_policy().is_none()
                                && module.conclusions().is_empty()
                        })
                    })
            });
        let outside_environment = self.separate_environment(&owners, &index);
        Some(CommandScope {
            binding,
            separate_rules: [
                outside_policy.then_some(ARCH_SEMANTIC_RULE_ID),
                outside_environment.then_some(PROGRAM_ENVIRONMENT_RULE_ID),
                outside_environment.then_some(PROGRAM_RETRY_RULE_ID),
                outside_environment.then_some(PROGRAM_RECOVERY_RULE_ID),
                outside_effect.then_some(PROGRAM_EFFECT_RULE_ID),
                outside_state.then_some(PROGRAM_STATE_RULE_ID),
                outside_behavior.then_some(BEHAVIOR_REALIZATION_RULE_ID),
                outside_behavior.then_some(BEHAVIOR_BYPASS_RULE_ID),
            ]
            .into_iter()
            .flatten()
            .collect(),
        })
    }

    fn separate_environment(
        &self,
        owners: &std::collections::BTreeSet<&str>,
        index: &crate::program_semantics::SymbolReferenceIndex<'_>,
    ) -> bool {
        !owners.is_empty()
            && self.environmental_analysis.is_some_and(|analysis| {
                let model = analysis.model();
                let operations = model.operations();
                if operations.is_empty()
                    || self
                        .semantic_analysis
                        .is_none_or(|semantic| semantic.model().psm_digest() != model.psm_digest())
                {
                    return false;
                }
                operations.iter().all(|operation| {
                    let Ok(Some(boundary)) = index.resolve(operation.boundary()) else {
                        return false;
                    };
                    let symbol = boundary.symbol();
                    symbol.has_body()
                        && symbol.source_path().strip_suffix(".rs").is_some()
                        && symbol.fortress_module() == operation.boundary_module()
                        && !owners.contains(symbol.fortress_module())
                        && !operation.outcomes().is_empty()
                        && operation.outcomes().iter().all(|outcome| {
                            outcome.terminal()
                                && outcome.handling()
                                    == crate::environmental_semantics::HandlingStatus::Handled
                                && outcome.continuation() == Some(symbol.id())
                        })
                })
            })
    }

    /// Adds verified Go v8 workspace authority for rule-specific coverage.
    #[must_use]
    pub const fn with_go_workspace_receipt_v8(mut self, admitted: bool) -> Self {
        self.go_workspace_receipt_v8 = admitted;
        self
    }

    /// Adds the complete observed test inventory, including missing governance identities.
    #[must_use]
    pub const fn with_rust_test_observations(
        mut self,
        observations: &'a [RustTestObservation],
    ) -> Self {
        self.rust_test_observations = Some(observations);
        self
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct EvaluationInputs<'a> {
    rust_test_observations: Option<&'a [RustTestObservation]>,
    documentation: Option<&'a DocumentationConformanceReport>,
    contract_coherency: Option<&'a ContractCoherencyEvaluation>,
    architecture_realization: Option<&'a ArchitectureRealization>,
    behavioral_semantics: Option<&'a BehavioralSemanticsEvaluation>,
    behavioral_realization: Option<&'a BehavioralRealizationEvaluation>,
    semantic_analysis: Option<&'a SemanticAnalysisEvaluation>,
    state_effect_analysis: Option<&'a StateEffectAnalysisEvaluation>,
    semantic_conformance: Option<&'a SemanticConformanceEvaluation>,
    information_flow_analysis: Option<&'a InformationFlowEvaluation>,
    environmental_analysis: Option<&'a EnvironmentalAnalysisEvaluation>,
    reference_resolution: Option<&'a ReferenceResolutionEvaluation>,
    source_architecture: Option<&'a SourceArchitectureEvaluation>,
    command_binding: Option<&'a CommandScope<'a>>,
    go_workspace_receipt_v8: bool,
    observed_files: Option<&'a std::collections::BTreeMap<String, Vec<u8>>>,
    go_graph: Option<&'a NativeLanguageGraph>,
}

impl<'a> From<CompleteEvaluationInputs<'a>> for EvaluationInputs<'a> {
    fn from(inputs: CompleteEvaluationInputs<'a>) -> Self {
        Self {
            rust_test_observations: inputs.rust_test_observations,
            documentation: Some(inputs.documentation),
            contract_coherency: Some(inputs.contract_coherency),
            architecture_realization: Some(inputs.architecture_realization),
            behavioral_semantics: Some(inputs.behavioral_semantics),
            behavioral_realization: inputs.behavioral_realization,
            semantic_analysis: inputs.semantic_analysis,
            state_effect_analysis: inputs.state_effect_analysis,
            semantic_conformance: inputs.semantic_conformance,
            information_flow_analysis: inputs.information_flow_analysis,
            environmental_analysis: inputs.environmental_analysis,
            reference_resolution: Some(inputs.reference_resolution),
            source_architecture: Some(inputs.source_architecture),
            command_binding: inputs.command_binding,
            go_workspace_receipt_v8: inputs.go_workspace_receipt_v8,
            observed_files: inputs.observed_files,
            go_graph: inputs.go_graph,
        }
    }
}

impl SnapshotRuleEngine {
    /// Returns the built-in Snapshot Governance evaluator registry.
    #[must_use]
    pub const fn builtin() -> Self {
        Self
    }

    /// Evaluates every rule in the exact loaded standard bundle truthfully.
    ///
    /// Rules currently use their governed universal applicability. A rule with
    /// no registered Snapshot Governance evaluator is `UNSUPPORTED`, never
    /// `PASSED`. Execution records and findings are sorted deterministically.
    ///
    /// # Errors
    ///
    /// Returns [`EvaluationError`] when the snapshot and standard editions
    /// disagree or a native evaluator cannot normalize its finding.
    pub fn evaluate(
        &self,
        standard: &StandardBundle,
        snapshot: &RepositorySnapshot,
        architecture: &ArchitectureManifest,
    ) -> Result<SnapshotEvaluation, EvaluationError> {
        Self::evaluate_internal(
            standard,
            snapshot,
            architecture,
            EvaluationInputs::default(),
        )
    }

    /// Evaluates the bundle with all currently supported snapshot-bound inputs.
    ///
    /// # Errors
    ///
    /// Returns [`EvaluationError`] under the same conditions as [`Self::evaluate`].
    pub fn evaluate_complete(
        &self,
        standard: &StandardBundle,
        snapshot: &RepositorySnapshot,
        architecture: &ArchitectureManifest,
        inputs: CompleteEvaluationInputs<'_>,
    ) -> Result<SnapshotEvaluation, EvaluationError> {
        Self::evaluate_internal(standard, snapshot, architecture, inputs.into())
    }

    /// Evaluates the bundle using one Standard-resolved project profile composition.
    ///
    /// Unselected rules remain visible as `NOT_APPLICABLE` with an explicit
    /// profile reason and cannot produce findings. Profile resolution occurs
    /// before this boundary.
    ///
    /// # Errors
    ///
    /// Returns [`EvaluationError`] under the same conditions as [`Self::evaluate`].
    pub fn evaluate_complete_with_profiles(
        &self,
        standard: &StandardBundle,
        snapshot: &RepositorySnapshot,
        architecture: &ArchitectureManifest,
        inputs: CompleteEvaluationInputs<'_>,
        profiles: &ResolvedProfiles,
    ) -> Result<SnapshotEvaluation, EvaluationError> {
        Self::evaluate_internal_with_profiles(
            standard,
            snapshot,
            architecture,
            inputs.into(),
            Some(profiles),
        )
    }

    fn evaluate_internal(
        standard: &StandardBundle,
        snapshot: &RepositorySnapshot,
        architecture: &ArchitectureManifest,
        inputs: EvaluationInputs<'_>,
    ) -> Result<SnapshotEvaluation, EvaluationError> {
        Self::evaluate_internal_with_profiles(standard, snapshot, architecture, inputs, None)
    }

    fn evaluate_internal_with_profiles(
        standard: &StandardBundle,
        snapshot: &RepositorySnapshot,
        architecture: &ArchitectureManifest,
        inputs: EvaluationInputs<'_>,
        profiles: Option<&ResolvedProfiles>,
    ) -> Result<SnapshotEvaluation, EvaluationError> {
        validate_standard_edition(standard, snapshot)?;

        let content = (crate::standard::supports_content(standard.edition())
            && profiles.is_none_or(|p| p.rule_applicable(REPO_MODULE_RULE_ID)))
        .then(|| content_assessment(inputs));
        let go_source_present = snapshot
            .files()
            .iter()
            .any(|file| file.path().strip_suffix(".go").is_some());
        // The native test observer admits test declarations only in _test.go
        // files. Keep every candidate in scope, even one excluded by build tags.
        let go_test_present = go_source_present
            && snapshot
                .files()
                .iter()
                .any(|file| file.path().ends_with("_test.go"));
        let mut rules = Vec::with_capacity(standard.rules().len());
        let mut findings = Vec::new();
        for rule in standard.rules() {
            let (mut execution, mut rule_findings) =
                if profiles.is_some_and(|profiles| !profiles.rule_applicable(rule.id())) {
                    unselected_profile_execution(rule.id(), profiles.expect("checked profile"))
                } else if let Some(result) = content
                    .as_ref()
                    .filter(|_| rule.id() == REPO_MODULE_RULE_ID)
                {
                    content_execution(rule.id(), result)?
                } else {
                    evaluate_rule(
                        rule.id(),
                        standard.edition(),
                        snapshot,
                        architecture,
                        inputs,
                    )?
                };
            if let Some(assessment) = &content {
                apply_content_scope(assessment, inputs, &mut execution);
            }
            if go_source_present
                && execution.state == RuleExecutionState::Passed
                && requires_go_coverage(rule.id(), go_test_present)
                && !go_rule_covered(snapshot, inputs, rule.id())
            {
                execution.state = RuleExecutionState::Unsupported;
                execution.detail = format!(
                    "Go source is present, but this rule lacks complete admitted Go semantic coverage. {}",
                    execution.detail
                );
            }
            if let Some(binding) = inputs.command_binding
                && requires_go_coverage(rule.id(), go_test_present)
            {
                use std::fmt::Write as _;
                let _ = write!(
                    execution.detail,
                    " Named command observation {}.",
                    binding.binding
                );
                if execution.state == RuleExecutionState::Passed
                    && let Some(detail) = binding.scope_detail(rule.id())
                {
                    let _ = write!(execution.detail, " {detail}");
                }
            }
            rules.push(execution);
            findings.append(&mut rule_findings);
        }
        rules.sort_unstable_by(|left, right| left.rule_id.cmp(&right.rule_id));
        findings.sort();

        Ok(SnapshotEvaluation {
            content: content.and_then(Result::ok),
            standard_edition: standard.edition().into(),
            snapshot_fingerprint: snapshot.snapshot_fingerprint().into(),
            rules,
            findings,
        })
    }
}

fn go_rule_covered(
    snapshot: &RepositorySnapshot,
    inputs: EvaluationInputs<'_>,
    rule_id: &str,
) -> bool {
    if rule_id == PROGRAM_DOMAIN_RULE_ID
        && let Some(scope) = inputs.command_binding
    {
        let Some(semantic) = inputs.semantic_analysis else {
            return false;
        };
        return semantic.command_coverage.as_ref().is_some_and(|report| {
            report.binding == scope.binding
                && report.groups > 0
                && report.proved_groups == report.groups
                && inputs.state_effect_analysis.is_some_and(|effects| {
                    effects.model().psm_digest() == semantic.model().psm_digest()
                })
        }) && go_source_coverage_admitted(snapshot, inputs, SOURCE_ARTIFACT_RULE_ID);
    }
    if inputs
        .command_binding
        .is_some_and(|scope| scope.separate(rule_id))
    {
        return go_source_coverage_admitted(snapshot, inputs, SOURCE_ARTIFACT_RULE_ID);
    }
    match rule_id {
        SOURCE_PROFILE_RULE_ID | SOURCE_ARTIFACT_RULE_ID | ARCH_REALIZATION_RULE_ID => {
            return go_source_coverage_admitted(snapshot, inputs, rule_id);
        }
        PROGRAM_DOMAIN_RULE_ID
        | PROGRAM_EFFECT_RULE_ID
        | PROGRAM_STATE_RULE_ID
        | PROGRAM_INFOFLOW_RULE_ID
        | ARCH_SEMANTIC_RULE_ID => {}
        _ => return false,
    }
    let (Some(graph), Some(semantic), Some(effects)) = (
        inputs.go_graph,
        inputs.semantic_analysis,
        inputs.state_effect_analysis,
    ) else {
        return false;
    };
    // Only selected tests with a proved predicate can discharge contract
    // checks. Architecture also accepts other completely effect-free bodies.
    let mut selected = graph
        .packages
        .iter()
        .flat_map(|package| &package.source_files)
        .map(String::as_str)
        .collect::<std::collections::BTreeSet<_>>();
    let closed = graph.closed_test_files();
    selected.extend(closed.iter().copied());
    let production = |kind: &str| matches!(kind, "FUNCTION" | "METHOD");
    if !graph.symbols.iter().any(|symbol| production(&symbol.kind))
        || graph.symbols.iter().any(|symbol| {
            !symbol.has_body
                || !(production(&symbol.kind)
                    || (symbol.kind == "TEST_FUNCTION"
                        && (rule_id == ARCH_SEMANTIC_RULE_ID || symbol.test_predicate.is_some())
                        && closed.contains(symbol.declaration.path.as_str())))
        })
        || !graph.source_declarations.as_ref().is_some_and(|items| {
            items
                .iter()
                .all(|item| matches!(item.kind.as_str(), "TYPE" | "CONSTANT"))
        })
        || snapshot.files().iter().any(|file| {
            file.path().strip_suffix(".go").is_some() && !selected.contains(file.path())
        })
        || !go_source_coverage_admitted(snapshot, inputs, rule_id)
        || semantic.model().psm_digest() != effects.model().psm_digest()
    {
        return false;
    }
    if rule_id == PROGRAM_STATE_RULE_ID {
        return effects.model().proves_native_state(graph);
    }
    if !effects
        .model()
        .covers_native_bodies(graph, rule_id == PROGRAM_EFFECT_RULE_ID)
    {
        return false;
    }
    match rule_id {
        PROGRAM_DOMAIN_RULE_ID => {
            semantic.model().proves_native_domains(graph)
                && (!graph.symbols.iter().any(|s| s.kind == "METHOD")
                    || effects.model().proves_native_state(graph))
        }
        PROGRAM_EFFECT_RULE_ID => true,
        PROGRAM_INFOFLOW_RULE_ID => inputs.information_flow_analysis.is_some_and(|flow| {
            flow.model()
                .proves_native_sinks(semantic.model().psm_digest())
        }),
        ARCH_SEMANTIC_RULE_ID => inputs.semantic_conformance.is_some_and(|result| {
            let summary = result.model().summary();
            summary.deny_claims_passed() > 0
                && summary.deny_claims_passed() == summary.evaluative_deny_claims()
        }),
        _ => false,
    }
}

fn go_source_coverage_admitted(
    snapshot: &RepositorySnapshot,
    inputs: EvaluationInputs<'_>,
    rule_id: &str,
) -> bool {
    let (version, archetype) = match (inputs.go_workspace_receipt_v8, inputs.command_binding) {
        (true, None) => (QUALIFIED_GO_SOURCE_PROFILE_VERSION, "GO_PACKAGE_SOURCE"),
        (false, Some(_))
            if crate::standard::admits_command_observations(snapshot.standard_edition()) =>
        {
            ("0.3.0", "GO_COMMAND_SOURCE")
        }
        _ => return false,
    };
    let Some(source) = inputs.source_architecture else {
        return false;
    };
    snapshot
        .files()
        .iter()
        .filter(|file| file.path().strip_suffix(".go").is_some())
        .all(|file| {
            source.model().artifacts().iter().any(|artifact| {
                artifact.path() == file.path()
                    && artifact.profile().profile_id() == Some(GO_SOURCE_PROFILE_ID)
                    && artifact.profile().profile_version() == Some(version)
                    && artifact.profile().status() == ArchetypeResolution::Resolved
                    && (rule_id != SOURCE_ARTIFACT_RULE_ID
                        || (artifact.has_authored_responsibility()
                            && artifact.profile().archetype_id() == Some(archetype)
                            && artifact.profile().structural_facts().iter().any(|fact| {
                                fact.kind() == "PACKAGE_CLAUSE"
                                    && fact.coverage() == RegionCoverage::Observed
                            })))
            })
        })
}

fn requires_go_coverage(rule_id: &str, go_test_present: bool) -> bool {
    // CCG topology and source-observed tests are still mandatory in the
    // evaluators. Ordinary Go production files cannot add tests to that inventory.
    if matches!(rule_id, TEST_TRACEABILITY_RULE_ID | TEST_BOUNDARY_RULE_ID) {
        return go_test_present;
    }
    matches!(
        rule_id,
        ARCH_REALIZATION_RULE_ID
            | ARCH_SEMANTIC_RULE_ID
            | BEHAVIOR_REALIZATION_RULE_ID
            | BEHAVIOR_BYPASS_RULE_ID
            | PROGRAM_DOMAIN_RULE_ID
            | PROGRAM_STATE_RULE_ID
            | PROGRAM_EFFECT_RULE_ID
            | PROGRAM_INFOFLOW_RULE_ID
            | PROGRAM_ENVIRONMENT_RULE_ID
            | PROGRAM_RETRY_RULE_ID
            | PROGRAM_RECOVERY_RULE_ID
            | SOURCE_PROFILE_RULE_ID
            | SOURCE_ARTIFACT_RULE_ID
    )
}

fn unselected_profile_execution(
    rule_id: &str,
    profiles: &ResolvedProfiles,
) -> (RuleExecution, Vec<CanonicalFinding>) {
    (
        RuleExecution {
            rule_id: rule_id.into(),
            state: RuleExecutionState::NotApplicable,
            applicable: false,
            applicability_reason: Some("UNSELECTED_BY_GOVERNANCE_PROFILE".into()),
            findings: 0,
            detail: format!(
                "Rule is outside the explicit `{}` layout profile composition: {}.",
                profiles.layout_id(),
                profiles.selected_profiles().join(", ")
            ),
        },
        Vec::new(),
    )
}

fn evaluate_rule(
    rule_id: &str,
    edition: &str,
    snapshot: &RepositorySnapshot,
    architecture: &ArchitectureManifest,
    inputs: EvaluationInputs<'_>,
) -> Result<(RuleExecution, Vec<CanonicalFinding>), EvaluationError> {
    match rule_id {
        STABLE_ID_RULE_ID => Ok((
            RuleExecution {
                rule_id: rule_id.into(),
                state: RuleExecutionState::Passed,
                applicable: true,
                applicability_reason: None,
                findings: 0,
                detail: "The loaded Standard, Project, Module Contract v2 ecosystem, CCG, snapshot, and finding identities passed their canonical StableId/RuleId constructors before evaluation.".into(),
            },
            Vec::new(),
        )),
        ARCH_DEPENDENCY_RULE_ID => dependency_execution(rule_id, architecture, edition),
        ARCH_REALIZATION_RULE_ID => Ok(inputs.architecture_realization.map_or_else(
            || unsupported_execution(rule_id, "Architecture realization requires one snapshot-bound observed implementation and one compiled CCG reconciliation."),
            |result| realization_execution(rule_id, result),
        )),
        ARCH_SEMANTIC_RULE_ID => Ok(inputs.semantic_conformance.map_or_else(
            || unsupported_execution(rule_id, "Module semantic conformance requires one CCG, PSM, State/Effect v2 result, and Architecture Realization reconciliation."),
            |result| semantic_conformance_execution(rule_id, result),
        )),
        BEHAVIOR_FLOW_RULE_ID => Ok(inputs.behavioral_semantics.map_or_else(
            || unsupported_execution(rule_id, "Behavioral-flow evaluation requires one Intended BFG compiled from the audit CCG."),
            |result| behavior_execution(rule_id, result),
        )),
        BEHAVIOR_REALIZATION_RULE_ID | BEHAVIOR_BYPASS_RULE_ID => {
            Ok(inputs.behavioral_realization.map_or_else(
                || unsupported_execution(rule_id, "Behavioral realization requires one Intended BFG, the canonical program/value/state/information/environment semantic stack, and validated distributed realization authority."),
                |result| behavioral_realization_execution(rule_id, result),
            ))
        }
        PROGRAM_DOMAIN_RULE_ID => Ok(inputs.semantic_analysis.map_or_else(
            || unsupported_execution(rule_id, "Program-domain evaluation requires one snapshot-bound PSM and its distributed Function Contract v3/v4 set."),
            |result| semantic_execution(rule_id, result),
        )),
        PROGRAM_STATE_RULE_ID => Ok(inputs.state_effect_analysis.map_or_else(
            || unsupported_execution(rule_id, "Program-state evaluation requires one snapshot-bound PSM, Semantic Analysis result, State Contract set, and Function Contract v3/v4 set."),
            |result| state_effect_execution(rule_id, result, true),
        )),
        PROGRAM_EFFECT_RULE_ID => Ok(inputs.state_effect_analysis.map_or_else(
            || unsupported_execution(rule_id, "Program-effect evaluation requires one snapshot-bound PSM and State/Effect Analysis result."),
            |result| state_effect_execution(rule_id, result, false),
        )),
        PROGRAM_INFOFLOW_RULE_ID => Ok(inputs.information_flow_analysis.map_or_else(
            || unsupported_execution(rule_id, "Program information-flow evaluation requires one snapshot-bound PSM, Semantic Analysis result, State/Effect result, policy, and Function Contract v3/v4 set."),
            |result| information_flow_execution(rule_id, result),
        )),
        PROGRAM_ENVIRONMENT_RULE_ID | PROGRAM_RETRY_RULE_ID | PROGRAM_RECOVERY_RULE_ID => {
            Ok(inputs.environmental_analysis.map_or_else(
                || unsupported_execution(rule_id, "Environmental evaluation requires one snapshot-bound PSM and the canonical value, state/effect, information-flow, Function Contract, and Environment Contract models."),
                |result| environmental_execution(rule_id, result),
            ))
        }
        ARCH_OWNERSHIP_RULE_ID => ownership_execution(rule_id, architecture, snapshot, edition),
        REPO_MODULE_RULE_ID => placement_execution(rule_id, snapshot, edition),
        REPO_DOCS_RULE_ID => Ok(inputs.documentation.map_or_else(
            || unsupported_execution(rule_id, "Documentation evaluation requires snapshot-bound repository bytes and canonical Module contracts."),
            |report| documentation_execution(rule_id, report),
        )),
        REPO_REFERENCE_RULE_ID => Ok(inputs.reference_resolution.map_or_else(
            || unsupported_execution(rule_id, "Reference evaluation requires one CCG-bound resolution index compiled from exact snapshot bytes."),
            |result| reference_execution(rule_id, result),
        )),
        SOURCE_PROFILE_RULE_ID | SOURCE_ARTIFACT_RULE_ID => {
            Ok(inputs.source_architecture.map_or_else(
                || unsupported_execution(rule_id, "Source Architecture evaluation requires Project Filing ownership, edition-specific independent file responsibilities, exact source bytes, and the validated Source Profile registry."),
                |result| source_architecture_execution(rule_id, result),
            ))
        }
        CONTRACT_COHERENCY_RULE_ID => Ok(inputs.contract_coherency.map_or_else(
            || unsupported_execution(rule_id, "Contract coherency requires canonical Module Contract v2 repository bytes, observed test evidence, and parsed README relationship projections."),
            |result| contract_execution(rule_id, result),
        )),
        TEST_TRACEABILITY_RULE_ID => traceability_from_inputs(rule_id, edition, inputs),
        TEST_BOUNDARY_RULE_ID => testing_boundary_from_inputs(rule_id, edition, inputs),
        _ => Ok(unsupported_execution(
            rule_id,
            "No Snapshot Governance evaluator is registered for this rule.",
        )),
    }
}

fn reference_execution(
    rule_id: &str,
    result: &ReferenceResolutionEvaluation,
) -> (RuleExecution, Vec<CanonicalFinding>) {
    let findings = result.findings().to_vec();
    let summary = result.index().summary();
    (
        RuleExecution {
            rule_id: rule_id.into(),
            state: if findings.is_empty() {
                RuleExecutionState::Passed
            } else {
                RuleExecutionState::Failed
            },
            applicable: true,
            applicability_reason: None,
            findings: findings.len(),
            detail: format!(
                "Reference Resolution v1 resolved {} Module(s), {} semantic reference(s), {} same-boundary relative reference(s), {} path projection(s), and {} authored resolution boundary location(s), with {} finding(s).",
                summary.modules(),
                summary.semantic_references(),
                summary.local_references(),
                summary.physical_projections(),
                summary.authored_resolution_boundaries(),
                findings.len(),
            ),
        },
        findings,
    )
}

fn source_architecture_execution(
    rule_id: &str,
    result: &SourceArchitectureEvaluation,
) -> (RuleExecution, Vec<CanonicalFinding>) {
    let findings = result
        .findings()
        .iter()
        .filter(|finding| finding.rule_id() == rule_id)
        .cloned()
        .collect::<Vec<_>>();
    let summary = result.model().summary();
    (
        RuleExecution {
            rule_id: rule_id.into(),
            state: if findings.is_empty() {
                RuleExecutionState::Passed
            } else {
                RuleExecutionState::Failed
            },
            applicable: true,
            applicability_reason: None,
            findings: findings.len(),
            detail: format!(
                "Source Architecture v1 inventoried {} governed artifact(s), synchronized {} authored responsibility record(s), retained {} PROFILE_NOT_REGISTERED language result(s), and produced {} finding(s) for this rule.",
                summary.artifacts(),
                summary.documented_responsibilities(),
                summary.profile_not_registered(),
                findings.len(),
            ),
        },
        findings,
    )
}

fn traceability_from_inputs(
    rule_id: &str,
    edition: &str,
    inputs: EvaluationInputs<'_>,
) -> Result<(RuleExecution, Vec<CanonicalFinding>), EvaluationError> {
    let Some(contract_coherency) = inputs.contract_coherency else {
        return Ok(unsupported_execution(
            rule_id,
            "Traceability evaluation requires a compiled CCG.",
        ));
    };
    contract_coherency.graph().map_or_else(
        || {
            Ok(unsupported_execution(
                rule_id,
                "Traceability evaluation requires a compiled CCG verification topology.",
            ))
        },
        |ccg| {
            if ccg.observed_tests().is_none() {
                return Ok(unsupported_execution(
                    rule_id,
                    "Traceability evaluation lacks source-observed CCG Tests.",
                ));
            }
            traceability_execution(rule_id, ccg, inputs.rust_test_observations, edition)
        },
    )
}

fn testing_boundary_from_inputs(
    rule_id: &str,
    edition: &str,
    inputs: EvaluationInputs<'_>,
) -> Result<(RuleExecution, Vec<CanonicalFinding>), EvaluationError> {
    let Some(contract_coherency) = inputs.contract_coherency else {
        return Ok(unsupported_execution(
            rule_id,
            "Testing-boundary evaluation requires resolved Module contracts and source-observed CCG Tests.",
        ));
    };
    contract_coherency.graph().map_or_else(
        || {
            Ok(unsupported_execution(
                rule_id,
                "Testing-boundary evaluation requires a successfully resolved Module Contract v2 ecosystem.",
            ))
        },
        |ccg| {
            if ccg.observed_tests().is_none() {
                return Ok(unsupported_execution(
                    rule_id,
                    "Testing-boundary evaluation lacks source-observed CCG Tests.",
                ));
            }
            testing_boundary_execution(rule_id, ccg, edition)
        },
    )
}

fn behavior_execution(
    rule_id: &str,
    result: &BehavioralSemanticsEvaluation,
) -> (RuleExecution, Vec<CanonicalFinding>) {
    let findings = result.findings().to_vec();
    let summary = result.graph().summary();
    let applicable = summary.modeled_features() > 0;
    (
        RuleExecution {
            rule_id: rule_id.into(),
            state: completed_state(applicable, findings.len()),
            applicable,
            applicability_reason: (!applicable).then(|| "NO_MODELED_BEHAVIOR_FEATURES".into()),
            findings: findings.len(),
            detail: format!(
                "Intended BFG v1 compiled {} modeled Feature(s): {} coherent, {} incoherent, with {} unmodeled Feature(s) preserved as {} and {} finding(s).",
                summary.modeled_features(),
                summary.coherent_features(),
                summary.incoherent_features(),
                summary.unmodeled_features(),
                "UNMODELED",
                findings.len(),
            ),
        },
        findings,
    )
}

fn behavioral_realization_execution(
    rule_id: &str,
    result: &BehavioralRealizationEvaluation,
) -> (RuleExecution, Vec<CanonicalFinding>) {
    let findings = if rule_id == BEHAVIOR_BYPASS_RULE_ID {
        result.bypass_findings().to_vec()
    } else {
        result.realization_findings().to_vec()
    };
    let summary = result.graph().summary();
    let applicable = summary.opted_in_features() > 0;
    (
        RuleExecution {
            rule_id: rule_id.into(),
            state: completed_state(applicable, findings.len()),
            applicable,
            applicability_reason: (!applicable).then(|| "NO_OPTED_IN_BEHAVIOR_FEATURES".into()),
            findings: findings.len(),
            detail: format!(
                "Realized BFG v1 reconciled {} opted-in Feature(s), with {} realization contradiction(s), {} proven dominator bypass(es), and {} finding(s) for this rule; incomplete semantic coverage remains explicit.",
                summary.opted_in_features(),
                summary.realization_violations(),
                summary.proven_bypasses(),
                findings.len(),
            ),
        },
        findings,
    )
}

fn semantic_execution(
    rule_id: &str,
    result: &SemanticAnalysisEvaluation,
) -> (RuleExecution, Vec<CanonicalFinding>) {
    let findings = result.findings().to_vec();
    let coverage = result.model().coverage();
    let mut detail = format!(
        "Semantic Analysis v1 evaluated {} function summary(ies), {} distributed Function Contract(s), and produced {} supported program-domain contradiction(s); unsupported semantics remain explicit.",
        coverage.functions_analyzed(),
        coverage.function_contracts(),
        coverage.violations(),
    );
    if let Some(report) = &result.command_coverage {
        detail.push(' ');
        detail.push_str(&report.detail());
    }
    (
        RuleExecution {
            rule_id: rule_id.into(),
            state: if findings.is_empty() {
                RuleExecutionState::Passed
            } else {
                RuleExecutionState::Failed
            },
            applicable: true,
            applicability_reason: None,
            findings: findings.len(),
            detail,
        },
        findings,
    )
}

fn state_effect_execution(
    rule_id: &str,
    result: &StateEffectAnalysisEvaluation,
    state_rule: bool,
) -> (RuleExecution, Vec<CanonicalFinding>) {
    let findings = if state_rule {
        result.state_findings().to_vec()
    } else {
        result.effect_findings().to_vec()
    };
    let coverage = result.model().coverage();
    (
        RuleExecution {
            rule_id: rule_id.into(),
            state: if findings.is_empty() {
                RuleExecutionState::Passed
            } else {
                RuleExecutionState::Failed
            },
            applicable: true,
            applicability_reason: None,
            findings: findings.len(),
            detail: format!(
                "State and Effect Analysis v1 evaluated {} function summary(ies) and produced {} supported contradiction(s) for this rule; unknown and unclassified semantics remain explicit.",
                coverage.functions(),
                findings.len(),
            ),
        },
        findings,
    )
}

fn semantic_conformance_execution(
    rule_id: &str,
    result: &SemanticConformanceEvaluation,
) -> (RuleExecution, Vec<CanonicalFinding>) {
    let findings = result.findings().to_vec();
    let summary = result.model().summary();
    let applicable = result.is_applicable();
    let state = if !applicable {
        RuleExecutionState::NotApplicable
    } else if !findings.is_empty() {
        RuleExecutionState::Failed
    } else if !result.coverage_findings().is_empty() {
        RuleExecutionState::Unsupported
    } else {
        RuleExecutionState::Passed
    };
    (
        RuleExecution {
            rule_id: rule_id.into(),
            state,
            applicable,
            applicability_reason: (!applicable)
                .then(|| "NO_EVALUATIVE_MODULE_SEMANTIC_POLICY".into()),
            findings: findings.len(),
            detail: format!(
                "Module semantic policy recorded {} authored authorization(s), including {} with supported observed usage across {} matched observation(s), and evaluated {} DENY claim(s) from {} authored policy set(s); DENY evaluation produced {} block-supported and {} advisory raw contradiction(s), including {} test-only and {} unknown-provenance advisory claim(s), and retained {} claim-relative not-evaluable finding(s), including {} claim(s) with NO_SEMANTIC_COVERAGE. Authorizations do not discharge conformance obligations, and undeclared policy or zero semantic coverage is never interpreted as permission.",
                summary.authored_authorizations(),
                summary.authorizations_with_observed_usage(),
                summary.authorization_observations(),
                summary.evaluative_deny_claims(),
                summary.modules_with_policy(),
                summary.blocking_findings(),
                summary.advisory_findings(),
                summary.test_only_advisory_claims(),
                summary.unknown_provenance_advisory_claims(),
                summary.not_evaluable_findings(),
                summary.no_semantic_coverage_claims(),
            ),
        },
        findings,
    )
}

fn information_flow_execution(
    rule_id: &str,
    result: &InformationFlowEvaluation,
) -> (RuleExecution, Vec<CanonicalFinding>) {
    let findings = result.findings().to_vec();
    let coverage = result.model().coverage();
    let applicable = result.model().has_applicable_sinks();
    (
        RuleExecution {
            rule_id: rule_id.into(),
            state: if !applicable {
                RuleExecutionState::NotApplicable
            } else if !findings.is_empty() {
                RuleExecutionState::Failed
            } else if result.model().has_unevaluable_operations() {
                RuleExecutionState::Unsupported
            } else {
                RuleExecutionState::Passed
            },
            applicable,
            applicability_reason: (!applicable).then(|| "NO_SELECTED_DECLARED_FLOW_SINKS".into()),
            findings: findings.len(),
            detail: format!(
                "Information Flow Analysis v2 evaluated project-defined ordered facets and produced {} supported information-flow contradiction(s); operation coverage and transformation assumptions remain explicit. This is not comprehensive information-flow security.",
                coverage.violations(),
            ),
        },
        findings,
    )
}

fn environmental_execution(
    rule_id: &str,
    result: &EnvironmentalAnalysisEvaluation,
) -> (RuleExecution, Vec<CanonicalFinding>) {
    let findings = match rule_id {
        PROGRAM_ENVIRONMENT_RULE_ID => result.environment_findings().to_vec(),
        PROGRAM_RETRY_RULE_ID => result.retry_findings().to_vec(),
        PROGRAM_RECOVERY_RULE_ID => result.recovery_findings().to_vec(),
        _ => Vec::new(),
    };
    let coverage = result.model().coverage();
    let applicable = coverage.operations() > 0;
    (
        RuleExecution {
            rule_id: rule_id.into(),
            state: completed_state(applicable, findings.len()),
            applicable,
            applicability_reason: (!applicable).then(|| "NO_MODELED_EXTERNAL_OPERATIONS".into()),
            findings: findings.len(),
            detail: format!(
                "Environmental Analysis v1 evaluated {} modeled external operation(s) and produced {} supported contradiction(s) for this rule; unknown and unsupported environment behavior remains explicit.",
                coverage.operations(),
                findings.len(),
            ),
        },
        findings,
    )
}

fn validate_standard_edition(
    standard: &StandardBundle,
    snapshot: &RepositorySnapshot,
) -> Result<(), EvaluationError> {
    if standard.edition() == snapshot.standard_edition() {
        return Ok(());
    }
    Err(EvaluationError::StandardEditionMismatch {
        bundle: standard.edition().into(),
        snapshot: snapshot.standard_edition().into(),
    })
}

fn realization_execution(
    rule_id: &str,
    result: &ArchitectureRealization,
) -> (RuleExecution, Vec<CanonicalFinding>) {
    let findings = result.findings().to_vec();
    let summary = result.summary();
    let scope = if result.records().iter().any(|record| {
        record
            .evidence()
            .iter()
            .any(|site| site.source_path().strip_suffix(".rs").is_none())
    }) {
        "Source"
    } else {
        "Rust"
    };
    (
        RuleExecution {
            rule_id: rule_id.into(),
            state: if findings.is_empty() {
                RuleExecutionState::Passed
            } else {
                RuleExecutionState::Failed
            },
            applicable: true,
            applicability_reason: None,
            findings: findings.len(),
            detail: format!(
                "{scope} realization reconciliation produced {} declared-and-observed, {} observed-undeclared, {} transitive-bypass, {} declared-unobserved, {} external, {} unresolved, {} unsupported, and {} invalid conclusion(s); capability realization remains unsupported.",
                summary.declared_and_observed(),
                summary.observed_undeclared(),
                summary.observed_transitive_bypass(),
                summary.declared_unobserved(),
                summary.external(),
                summary.unresolved(),
                summary.unsupported(),
                summary.invalid(),
            ),
        },
        findings,
    )
}

fn testing_boundary_execution(
    rule_id: &str,
    contracts: &crate::contract_coherency::ContractCoherencyGraph,
    standard_edition: &str,
) -> Result<(RuleExecution, Vec<CanonicalFinding>), EvaluationError> {
    let result = evaluate_testing_boundaries_from_ccg(contracts, standard_edition)
        .map_err(EvaluationError::Finding)?;
    let findings = result.findings().to_vec();
    Ok((
        completed_execution(
            rule_id,
            findings.len(),
            "recursive testing-boundary violation(s)",
        ),
        findings,
    ))
}

fn dependency_execution(
    rule_id: &str,
    architecture: &ArchitectureManifest,
    standard_edition: &str,
) -> Result<(RuleExecution, Vec<CanonicalFinding>), EvaluationError> {
    let finding = architecture
        .evaluate_acyclic_dependencies(standard_edition)
        .map_err(EvaluationError::Finding)?;
    let findings: Vec<CanonicalFinding> = finding.into_iter().collect();
    Ok((
        completed_execution(
            rule_id,
            findings.len(),
            "declared dependency-cycle violation(s)",
        ),
        findings,
    ))
}

fn ownership_execution(
    rule_id: &str,
    architecture: &ArchitectureManifest,
    snapshot: &RepositorySnapshot,
    standard_edition: &str,
) -> Result<(RuleExecution, Vec<CanonicalFinding>), EvaluationError> {
    let paths: Vec<String> = snapshot
        .files()
        .iter()
        .map(|file| file.path().to_owned())
        .collect();
    let result = evaluate_file_ownership(architecture, &paths, standard_edition)
        .map_err(EvaluationError::Finding)?;
    Ok((
        completed_execution(
            rule_id,
            result.findings().len(),
            "declared file ownership violation(s)",
        ),
        result.findings().to_vec(),
    ))
}

fn traceability_execution(
    rule_id: &str,
    ccg: &crate::contract_coherency::ContractCoherencyGraph,
    rust_test_observations: Option<&[RustTestObservation]>,
    standard_edition: &str,
) -> Result<(RuleExecution, Vec<CanonicalFinding>), EvaluationError> {
    let result = evaluate_ccg_test_traceability_from_ccg(ccg, standard_edition)
        .map_err(EvaluationError::Finding)?;
    let mut findings = result.findings().to_vec();
    if let Some(observations) = rust_test_observations {
        findings.extend(
            missing_test_identity_findings(observations, standard_edition)
                .map_err(EvaluationError::Finding)?,
        );
        findings.sort();
    }
    Ok((
        completed_execution(
            rule_id,
            findings.len(),
            "requirement/test traceability violation(s)",
        ),
        findings,
    ))
}

fn contract_execution(
    rule_id: &str,
    result: &ContractCoherencyEvaluation,
) -> (RuleExecution, Vec<CanonicalFinding>) {
    let findings = result.findings().to_vec();
    (
        RuleExecution {
            rule_id: rule_id.into(),
            state: if findings.is_empty() && result.is_coherent() {
                RuleExecutionState::Passed
            } else {
                RuleExecutionState::Failed
            },
            applicable: true,
            applicability_reason: None,
            findings: findings.len(),
            detail: format!(
                "CCG compilation ran with test-reference support {}, graph coherent {}, and produced {} CONTRACT-COHERENCY-001 finding(s); unsupported semantic classes: {}.",
                result.test_reference_resolution_supported(),
                result.is_coherent(),
                findings.len(),
                result.unsupported_semantics().join(", ")
            ),
        },
        findings,
    )
}

fn content_assessment(inputs: EvaluationInputs<'_>) -> Result<ContentAssessment, String> {
    let (files, graph) = inputs
        .observed_files
        .zip(
            inputs
                .contract_coherency
                .and_then(ContractCoherencyEvaluation::graph),
        )
        .ok_or_else(|| {
            "Content assessment requires snapshot bytes and the resolved contract graph.".to_owned()
        })?;
    crate::placement::assess_governed_content(files, graph)
}

fn apply_content_scope(
    result: &Result<ContentAssessment, String>,
    inputs: EvaluationInputs<'_>,
    execution: &mut RuleExecution,
) {
    if execution.state != RuleExecutionState::Passed
        || !matches!(
            execution.rule_id(),
            ARCH_REALIZATION_RULE_ID
                | PROGRAM_DOMAIN_RULE_ID
                | PROGRAM_STATE_RULE_ID
                | PROGRAM_EFFECT_RULE_ID
                | SOURCE_ARTIFACT_RULE_ID
                | SOURCE_PROFILE_RULE_ID
                | TEST_BOUNDARY_RULE_ID
                | TEST_TRACEABILITY_RULE_ID
        )
    {
        return;
    }
    if inputs
        .source_architecture
        .is_some_and(|source| !source.model().artifacts().is_empty())
        || inputs.go_graph.is_some()
        || inputs.command_binding.is_some()
    {
        return;
    }
    match result.as_ref().map(|assessment| assessment.execution_scope) {
        Ok(crate::placement::ExecutionScope::Executable) => (),
        Ok(crate::placement::ExecutionScope::ContentOnly) => {
            execution.state = RuleExecutionState::NotApplicable;
            execution.applicable = false;
            execution.applicability_reason = Some("NO_EXECUTABLE_RESPONSIBILITY".into());
            execution.detail = "The complete inventory and governed content declarations identify no executable subject for this rule.".into();
        }
        _ => {
            execution.state = RuleExecutionState::Unsupported;
            execution.detail = "The governed inventory does not establish whether this rule has an executable subject.".into();
        }
    }
}

fn content_execution(
    rule_id: &str,
    result: &Result<ContentAssessment, String>,
) -> Result<(RuleExecution, Vec<CanonicalFinding>), EvaluationError> {
    let assessment = match result {
        Ok(value) => value,
        Err(reason) => return Ok(unsupported_execution(rule_id, reason)),
    };
    let findings = assessment.findings().map_err(EvaluationError::Finding)?;
    let unresolved =
        assessment
            .observations
            .iter()
            .find_map(|(path, observation)| match observation {
                crate::placement::ContentObservation::Unresolved { reason } => {
                    Some(format!("{path}: {reason}"))
                }
                _ => None,
            });
    if let Some(reason) = unresolved.as_ref().filter(|_| findings.is_empty()) {
        return Ok(unsupported_execution(rule_id, reason));
    }
    let mut execution = completed_execution(
        rule_id,
        findings.len(),
        "filing and governed content violation(s)",
    );
    if let Some(reason) = unresolved {
        execution.detail = format!("{} Unresolved content: {reason}", execution.detail);
    }
    Ok((execution, findings))
}

fn placement_execution(
    rule_id: &str,
    snapshot: &RepositorySnapshot,
    standard_edition: &str,
) -> Result<(RuleExecution, Vec<CanonicalFinding>), EvaluationError> {
    let paths: Vec<String> = snapshot
        .files()
        .iter()
        .map(|file| file.path().to_owned())
        .collect();
    let findings =
        evaluate_module_grammar(&paths, standard_edition).map_err(EvaluationError::Finding)?;
    Ok((
        completed_execution(
            rule_id,
            findings.len(),
            "canonical Project Filing System violation(s)",
        ),
        findings,
    ))
}

fn documentation_execution(
    rule_id: &str,
    report: &DocumentationConformanceReport,
) -> (RuleExecution, Vec<CanonicalFinding>) {
    let findings = report.findings().to_vec();
    (
        RuleExecution {
            rule_id: rule_id.into(),
            state: if findings.is_empty() {
                RuleExecutionState::Passed
            } else {
                RuleExecutionState::Failed
            },
            applicable: true,
            applicability_reason: None,
            findings: findings.len(),
            detail: report.execution_detail(),
        },
        findings,
    )
}

fn completed_execution(rule_id: &str, findings: usize, subject: &str) -> RuleExecution {
    RuleExecution {
        rule_id: rule_id.into(),
        state: if findings == 0 {
            RuleExecutionState::Passed
        } else {
            RuleExecutionState::Failed
        },
        applicable: true,
        applicability_reason: None,
        findings,
        detail: format!("Evaluator ran and produced {findings} {subject}."),
    }
}

const fn completed_state(applicable: bool, findings: usize) -> RuleExecutionState {
    if !applicable {
        RuleExecutionState::NotApplicable
    } else if findings == 0 {
        RuleExecutionState::Passed
    } else {
        RuleExecutionState::Failed
    }
}

fn unsupported_execution(rule_id: &str, detail: &str) -> (RuleExecution, Vec<CanonicalFinding>) {
    (
        RuleExecution {
            rule_id: rule_id.into(),
            state: RuleExecutionState::Unsupported,
            applicable: true,
            applicability_reason: None,
            findings: 0,
            detail: detail.into(),
        },
        Vec::new(),
    )
}

/// Explains why a snapshot rule evaluation could not complete.
#[derive(Debug)]
pub enum EvaluationError {
    /// The loaded bundle and snapshot identify different standard editions.
    StandardEditionMismatch {
        /// Loaded bundle edition.
        bundle: String,
        /// Snapshot-declared edition.
        snapshot: String,
    },
    /// A native evaluator could not construct canonical finding evidence.
    Finding(FindingError),
}

impl Display for EvaluationError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::StandardEditionMismatch { bundle, snapshot } => write!(
                formatter,
                "standard edition mismatch: bundle `{bundle}`, snapshot `{snapshot}`"
            ),
            Self::Finding(error) => write!(formatter, "rule finding normalization failed: {error}"),
        }
    }
}

impl Error for EvaluationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Finding(error) => Some(error),
            Self::StandardEditionMismatch { .. } => None,
        }
    }
}
