//! End-to-end provider-independent Snapshot Governance repository audit.

#[path = "go_commands.rs"]
pub mod go_commands;

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::Write as _;
use std::fmt::{self, Display, Formatter};
use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use cpu_time::ProcessTime;
use memory_stats::{MemoryStats, memory_stats};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::affected_analysis::{
    AFFECTED_ANALYSIS_VERSION, AffectedAnalysis, AffectedInput, AffectedSnapshot, AffectedUnit,
    AffectedUnitKind, IncrementalProjectionCache, ProjectionCacheKey, ProjectionDependency,
    ProjectionKind, analyze_affected,
};
use crate::architecture::ArchitectureManifest;
use crate::architecture_diagnostics::{
    ArchitectureDiagnostic, ArchitectureDiagnosticError, derive_architecture_diagnostics,
};
use crate::architecture_realization::{ArchitectureRealization, reconcile_implementation};
use crate::behavioral_realization::{
    BehaviorRealizationContractError, BehaviorRealizationContractSource,
    BehavioralRealizationError, BehavioralRealizationEvaluation, RealizedBehavioralFlowGraph,
    evaluate_behavioral_realization_with_selection, load_behavior_realization_contracts,
};
use crate::behavioral_semantics::{
    BehavioralSemanticsError, IntendedBehavioralFlowGraph, evaluate_behavioral_semantics,
};
use crate::certification::{
    ArtifactEvidenceInput, BehavioralProjectionInput, BehavioralRealizationEvidenceInput,
    CertificationError, CertificationInput, CertificationProducts, CertificationProfile,
    CertificationSourceIdentity, EvidenceClass, EvidenceResult, GeneratedVerificationInput,
    GeneratedVerificationKind, GoSuiteExecution, RequirementEvidenceInput, RuleEvidenceInput,
    RustSuiteExecution, StandardIdentity, VerificationBinding, certification_source_digest,
    test_inventory_digest,
};
use crate::contract::evaluate_contract_coherency;
use crate::contract_coherency::{
    CcgCompilation, CcgObservedTestFact, ContractCoherencyGraph, ContractStandardIndex,
    LogicalModuleContractSource, compile_contract_coherency_graph_with_logical_modules,
};
use crate::control_layout::{
    ControlLayout, ControlRole, EFFECT_SUMMARY_AUTHORITY_PATH, EVIDENCE_ROOT,
    LEGACY_PROJECT_CONFIGURATION_PATH, PROJECT_CONFIGURATION_PATH,
};
use crate::documentation::{
    DocumentationEvaluationError, evaluate_documentation_snapshot_files,
    evaluate_repository_documentation, owned_code_file_responsibilities,
};
use crate::environmental_semantics::{
    EnvironmentContractError, EnvironmentContractSource, EnvironmentalAnalysisError,
    EnvironmentalAnalysisEvaluation, analyze_environmental_semantics, load_environment_contracts,
};
use crate::evaluation::{
    CompleteEvaluationInputs, EvaluationError, ProgramEvaluationInputs, RepositoryEvaluationInputs,
    RuleExecution, SnapshotRuleEngine,
};
use crate::finding::{CanonicalFinding, FindingError};
use crate::finding_governance::{
    FINDING_GOVERNANCE_PATH, FindingGovernanceDocument, FindingGovernanceError,
    FindingGovernanceEvaluation, evaluate_finding_governance,
};
use crate::go_observation::{
    GoBuildContext, GoBuildTestMode, GoCollectorPin, GoNativeWorkspaceObservation,
    GoObservationError, GoWorkspaceSelection, GoWorkspaceSnapshotEvidence,
    observe_go_workspace_snapshot_evidence_version,
};
use crate::heavy_admission::DirectoryIdentity;
use crate::implementation_observation::{
    ImplementationObservationError, ImplementationObservationInput, ModuleTerritory,
    ObservedImplementation, SnapshotBoundFile, SourceOwnership, SourceOwnershipAuthority,
    SourceOwnershipBasis, SourceOwnershipDiagnostic, SourceOwnershipResolution,
    observe_cargo_analysis_territories, observe_rust_implementation,
    resolve_inventory_ownership_with_logical_modules, resolve_selected_native_source_ownership,
    resolve_source_ownership_with_logical_modules,
};
use crate::information_flow::{
    InformationFlowAnalysisError, InformationFlowEvaluation, InformationFlowPolicyError,
    InformationFlowPolicySource, analyze_information_flow_with_selection,
    load_information_flow_policy,
};
use crate::native_observation::{
    NativeSource, NativeSourceError, observe_native_source, revalidate_native_source,
};
use crate::native_regions::{NativeRegionContext, NativeRegionError, NativeRegionInput};
use crate::native_return_observation::{
    ComposedNativeCallAnalysis, NativeCallObservation, SelectedNativeReturnAssessment,
    assess_selected_returns,
};
use crate::observation::{
    ObservationError, ObservationLimits, ObservationPolicy, ObservedFile, RepositoryObservation,
    SourceManifest, SourceView,
};
use crate::profile::{ProfileResolutionError, ResolvedProfiles, resolve_profiles};
use crate::program_semantics::go_observation::GoSelectedTestInventory;
use crate::program_semantics::native_callable::{
    ComposedProgramSemanticModel, LinkedNativeCallable, NativeCallableOutcome,
    SelectedNativeProgram,
};
use crate::program_semantics::{
    ProgramDependencyRead, ProgramInputRole, ProgramPreparationFallback, ProgramSemanticError,
    ProgramSemanticInput, ProgramSemanticModel, ProgramSemanticPreparation, ProgramSemanticWork,
    compile_program_semantic_model, prepare_program_semantics,
};
use crate::project::{
    AuthorityBinding, EvaluationKey, ProjectConfiguration, ProjectConfigurationLoadError,
    SourcePathBindingKind,
};
use crate::reference_resolution::{
    ReferenceResolutionError, ReferenceResolutionEvaluation,
    evaluate_reference_resolution_with_owners,
};
use crate::rust_test_analyzer::{
    RustAnalyzerError, RustTestEligibility, RustTestObservation, observe_observed_rust_tests,
};
use crate::semantic_analysis::{
    ComposedProgramDomainAnalysis, FunctionContractError, FunctionContractSource,
    ResolvedFunctionContracts, SemanticAnalysisError, SemanticAnalysisEvaluation,
    SemanticAnalysisPreparation, SemanticPreparationWork, analyze_program_domains,
    analyze_program_domains_prepared, load_function_contracts,
};
use crate::semantic_conformance::{
    SemanticConformanceError, SemanticConformanceEvaluation, evaluate_semantic_conformance,
};
use crate::snapshot::{
    RepositorySnapshot, SnapshotDocuments, SnapshotError,
    build_repository_snapshot_from_observation, observe_repository_stably,
    observe_repository_stably_bounded,
};
use crate::source_architecture::{
    CodeFileResponsibility, GO_SOURCE_PROFILE_ADAPTER, GeneratedSource, LanguageAssignment,
    SourceArchetypeObservation, SourceArchitectureEvaluation, SourceArchitectureInput,
    SourceArtifactInput, SourceArtifactModel, SourceArtifactOwnershipAuthority, SourceObservation,
    SourceProfileFact, SourceProfileRegistry, SourceVerificationRelationship,
    evaluate_source_architecture, observations_from_psm, observe_rust_source_profile,
};
use crate::standard::{StandardBundle, StandardLoadError, installed_standard_manifest};
use crate::state_effect_analysis::{
    OperationSummaryCatalog, StateContractError, StateContractSource, StateEffectAnalysisError,
    StateEffectAnalysisEvaluation, StateEffectPreparation, StateEffectPreparationWork,
    analyze_state_effects_with_summaries, analyze_state_effects_with_summaries_prepared,
    load_state_contracts,
};

const RUST_SOURCE_LANGUAGE_OBSERVER: &str = "fortress-core/program-semantics-v4";

/// Current stable machine-readable snapshot audit schema family.
pub const AUDIT_RESULT_SCHEMA_VERSION: u16 = 7;

/// Machine-local cache and exact semantic key for one repository projection.
pub struct RepositoryProjectionCache {
    root: PathBuf,
    prepared: PreparedAnalysis,
    cache: IncrementalProjectionCache,
    key: ProjectionCacheKey,
}

impl RepositoryProjectionCache {
    /// Returns the verified machine-local cache boundary.
    #[must_use]
    pub const fn cache(&self) -> &IncrementalProjectionCache {
        &self.cache
    }

    /// Returns the dependency-complete projection key.
    #[must_use]
    pub const fn key(&self) -> &ProjectionCacheKey {
        &self.key
    }

    /// Compiles the PSM from the exact stabilized inputs used by the cache key.
    ///
    /// # Errors
    ///
    /// Returns [`AuditError`] when implementation observation or PSM compilation fails.
    pub fn compile_psm(&self) -> Result<ProgramSemanticModel, AuditError> {
        let observation_input = analysis_implementation_input(&self.prepared);
        let observed = observe_rust_implementation(&observation_input)
            .map_err(AuditError::ImplementationObservation)?;
        compile_analysis_psm(&self.prepared, observation_input, &observed)
    }

    /// Compiles Source Artifacts from the exact stabilized inputs used by the cache key.
    ///
    /// # Errors
    ///
    /// Returns [`AuditError`] when source-profile observation or projection fails.
    pub fn compile_source_artifacts(&self) -> Result<SourceArtifactModel, AuditError> {
        compile_analysis_source_architecture(
            &self.prepared,
            None,
            &NativeArtifactProjection::default(),
        )
        .map(|value| value.model().clone())
    }

    /// Compiles State/Effect from the exact stabilized inputs used by the cache key.
    ///
    /// # Errors
    ///
    /// Returns [`AuditError`] when any semantic input or State/Effect evaluation fails.
    pub fn compile_state_effect(&self) -> Result<StateEffectAnalysisEvaluation, AuditError> {
        compile_observation_state_effect(&self.prepared)
    }

    /// Compiles semantic conformance from the exact stabilized inputs used by the cache key.
    ///
    /// # Errors
    ///
    /// Returns [`AuditError`] when governed snapshot preparation or evaluation fails.
    pub fn compile_semantic_conformance(
        &self,
    ) -> Result<SemanticConformanceEvaluation, AuditError> {
        compile_semantic_conformance_from_analysis(&self.root, self.prepared.clone())
    }

    /// Audits the exact stabilized inputs used by the cache key.
    ///
    /// # Errors
    ///
    /// Returns [`AuditError`] when governed audit preparation or evaluation fails.
    pub fn audit(&self) -> Result<AuditResult, AuditError> {
        if self.prepared.project_state == ProjectGovernanceState::Declared
            && self.prepared.ccg().is_some()
        {
            let prepared = prepare_audit_from_analysis(&self.root, self.prepared.clone())?;
            return audit_repository_with_prepared(&self.root, &prepared, true)
                .map(|(audit, _, _)| audit);
        }
        observation_only_audit(&self.prepared)
    }
}

/// Deterministic repository audit result; this is not certification evidence.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AuditResult {
    schema_version: u16,
    project_id: Option<String>,
    governance: AuditGovernance,
    standard: AuditStandard,
    snapshot_fingerprint: String,
    repository_content_fingerprint: String,
    outcome: AuditOutcome,
    summary: AuditSummary,
    finding_governance: FindingGovernanceEvaluation,
    rules: Vec<RuleExecution>,
    findings: Vec<CanonicalFinding>,
    diagnostics: Vec<ArchitectureDiagnostic>,
    unsupported_analysis: Vec<String>,
    observation: Option<AuditObservationSummary>,
    #[serde(skip)]
    evaluation_detail: Option<String>,
}

impl AuditResult {
    /// Returns whether all actually evaluated mandatory rules had no findings.
    #[must_use]
    pub fn is_success(&self) -> bool {
        self.outcome == AuditOutcome::Pass
    }

    /// Returns whether authored project authority was available and valid.
    #[must_use]
    pub fn is_governed(&self) -> bool {
        self.governance.project_authority == ProjectGovernanceState::Declared
    }

    /// Returns whether progressive enforcement has no new, reintroduced, or
    /// baseline-ineligible unexcepted violation.
    #[must_use]
    pub fn enforcement_success(&self) -> bool {
        self.finding_governance.is_success()
            && self.summary.unsupported == 0
            && self.governance.project_authority == ProjectGovernanceState::Declared
    }

    /// Returns finding lifecycle and disposition separately from raw conformance.
    #[must_use]
    pub const fn finding_governance(&self) -> &FindingGovernanceEvaluation {
        &self.finding_governance
    }

    /// Returns the exact Standard identity used for evaluation.
    #[must_use]
    pub fn standard_id(&self) -> &str {
        &self.standard.id
    }

    /// Returns the exact Standard edition used for evaluation.
    #[must_use]
    pub fn standard_edition(&self) -> &str {
        &self.standard.edition
    }

    /// Returns the exact stabilized snapshot fingerprint.
    #[must_use]
    pub fn snapshot_fingerprint(&self) -> &str {
        &self.snapshot_fingerprint
    }

    /// Returns deterministic audit summary counts.
    #[must_use]
    pub const fn summary(&self) -> &AuditSummary {
        &self.summary
    }

    /// Returns canonical findings.
    #[must_use]
    pub fn findings(&self) -> &[CanonicalFinding] {
        &self.findings
    }

    /// Returns evidence-backed architecture interpretations that do not affect outcome.
    #[must_use]
    pub fn diagnostics(&self) -> &[ArchitectureDiagnostic] {
        &self.diagnostics
    }

    /// Returns architecture conclusions deliberately unsupported by diagnostics v1.
    #[must_use]
    pub fn unsupported_analysis(&self) -> &[String] {
        &self.unsupported_analysis
    }

    /// Returns deterministic execution records for every applicable standard rule.
    #[must_use]
    pub fn rules(&self) -> &[RuleExecution] {
        &self.rules
    }

    /// Renders the progressive-enforcement view without changing raw audit truth.
    #[must_use]
    pub fn to_check_human(&self) -> String {
        self.render_human(AuditHumanView::ProgressiveCheck)
    }

    /// Renders the finding inventory with raw and enforcement states kept distinct.
    #[must_use]
    pub fn to_findings_human(&self) -> String {
        self.render_human(AuditHumanView::FindingInventory)
    }

    /// Serializes stable pretty JSON with deterministic collection ordering.
    ///
    /// # Errors
    ///
    /// Returns a serialization error if the current audit contract cannot be represented.
    pub fn to_json_pretty(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    /// Renders concise deterministic terminal output.
    #[must_use]
    pub fn to_human(&self) -> String {
        self.render_human(AuditHumanView::RawAudit)
    }

    #[allow(clippy::too_many_lines)]
    fn render_human(&self, view: AuditHumanView) -> String {
        let raw_outcome = match self.outcome {
            AuditOutcome::Pass => "PASS",
            AuditOutcome::Fail => "FAIL",
            AuditOutcome::Missing => "NOT_EVALUATED",
        };
        let project_authority = match self.governance.project_authority {
            ProjectGovernanceState::Declared => "DECLARED",
            ProjectGovernanceState::Absent => "MISSING",
            ProjectGovernanceState::Invalid => "INVALID",
        };
        let mut output = match view {
            AuditHumanView::RawAudit => format!(
                "Fortress Snapshot Audit\nRaw conformance: {raw_outcome}\nProject authority: {project_authority}\n"
            ),
            AuditHumanView::ProgressiveCheck => format!(
                "Fortress Progressive Check\nProgressive enforcement: {}\nRaw conformance: {raw_outcome}\nProject authority: {project_authority}\n",
                if self.enforcement_success() {
                    "PASS"
                } else {
                    "BLOCKED"
                }
            ),
            AuditHumanView::FindingInventory => format!(
                "Fortress Finding Inventory\nRaw conformance: {raw_outcome}\nProgressive enforcement: {}\nProject authority: {project_authority}\n",
                if self.enforcement_success() {
                    "PASS"
                } else {
                    "BLOCKED"
                }
            ),
        };
        if self.outcome == AuditOutcome::Missing {
            output.push_str("Governed conformance evaluation: NOT_EVALUABLE\nReason:\n  ");
            output.push_str(self.evaluation_detail());
            output.push_str(
                "\nImplementation observation remains available, but governed conclusions are unavailable until authored governance is valid and loadable.\n",
            );
        }
        let _ = write!(
            output,
            "Standard: {}\nSnapshot: {}\n\nRule summary:\n  evaluated/applicable: {}\n  PASS: {}\n  FAIL: {}\n  UNSUPPORTED: {}\n  NOT_APPLICABLE: {}\n\nRaw conformance findings:\n",
            self.standard.edition,
            self.snapshot_fingerprint,
            self.summary.rules_evaluated,
            self.summary.passed,
            self.summary.failed,
            self.summary.unsupported,
            self.summary.not_applicable
        );
        if self.findings.is_empty() {
            if self.outcome == AuditOutcome::Missing {
                output.push_str(
                    "Unavailable — governed evaluation did not run; an empty finding list is not a conformance result.\n",
                );
            } else {
                output.push_str("None — governed evaluation completed and produced no findings.\n");
            }
        } else {
            for finding in &self.findings {
                let location = finding.location().path().unwrap_or("repository");
                output.push_str("- [");
                output.push_str(finding.rule_id());
                output.push_str("] [");
                output.push_str(finding.finding_id());
                output.push_str("] ");
                output.push_str(&crate::wire::readable_text(location));
                output.push_str(": ");
                output.push_str(&crate::wire::readable_text(finding.message()));
                if let Some(governed) = self
                    .finding_governance
                    .findings()
                    .iter()
                    .find(|value| value.finding_id() == finding.finding_id())
                {
                    let _ = write!(
                        output,
                        " [lifecycle={:?}, disposition={:?}, enforcement={:?}]",
                        governed.lifecycle(),
                        governed.disposition(),
                        governed.enforcement()
                    );
                }
                output.push('\n');
            }
        }
        let non_passing_rules = self
            .rules
            .iter()
            .filter(|execution| execution.state() != crate::evaluation::RuleExecutionState::Passed)
            .collect::<Vec<_>>();
        if !non_passing_rules.is_empty() {
            output.push_str("\nNon-passing rule states:\n");
            for execution in non_passing_rules {
                let state = match execution.state() {
                    crate::evaluation::RuleExecutionState::Passed => "PASS",
                    crate::evaluation::RuleExecutionState::Failed => "FAIL",
                    crate::evaluation::RuleExecutionState::Unsupported => "UNSUPPORTED",
                    crate::evaluation::RuleExecutionState::NotApplicable => "NOT_APPLICABLE",
                };
                let _ = writeln!(
                    output,
                    "- [{}] {}: {}",
                    execution.rule_id(),
                    state,
                    crate::wire::readable_text(
                        execution
                            .applicability_reason()
                            .unwrap_or_else(|| execution.detail())
                    )
                );
            }
        }
        let governance = self.finding_governance.summary();
        output.push_str("\nFinding governance:\n");
        let _ = write!(
            output,
            "  new/blocking: {}\n  baselined/non-blocking: {}\n  excepted/non-blocking: {}\n  advisory-evidence/non-blocking: {}\n  reintroduced/blocking: {}\n  resolved baseline entries: {}\n  baseline-ineligible: {}\n",
            governance.new_blocking,
            governance.baselined_non_blocking,
            governance.excepted_non_blocking,
            governance.advisory_non_blocking,
            governance.reintroduced_blocking,
            governance.resolved_baseline_entries,
            governance.baseline_ineligible,
        );
        let _ = writeln!(
            output,
            "  unresolved baseline entries: {} (comparable retirement evidence required)",
            self.finding_governance.unresolved_baseline_entries().len()
        );
        for review in self.finding_governance.exception_reviews() {
            let _ = writeln!(
                output,
                "  exception {}: review={}, scope={}, authorization={}, applies={}",
                review.exception_id,
                review.review_state,
                review.scope_state,
                review.authorization_state,
                review.applicable
            );
        }
        output.push_str("\nArchitecture diagnostics:\n");
        if self.diagnostics.is_empty() {
            output.push_str("None\n");
        } else {
            for diagnostic in &self.diagnostics {
                output.push_str("- [");
                output.push_str(diagnostic.kind().as_str());
                output.push_str("] ");
                output.push_str(diagnostic.primary_module());
                output.push_str(": ");
                output.push_str(&crate::wire::readable_text(diagnostic.summary()));
                output.push('\n');
            }
        }
        output.push_str("\nUnsupported analysis:\n");
        if self.unsupported_analysis.is_empty() {
            output.push_str("None\n");
        } else {
            for unsupported in &self.unsupported_analysis {
                output.push_str("- ");
                output.push_str(unsupported);
                output.push('\n');
            }
        }
        if let Some(observation) = self.observation {
            output.push_str("\nAvailable implementation observation:\n");
            let _ = write!(
                output,
                "  files: {}\n  Rust sources: {}\n  PSM symbols: {}\n  source artifacts: {}\n  State/Effect functions: {}\n",
                observation.files,
                observation.rust_sources,
                observation.psm_symbols,
                observation.source_artifacts,
                observation.state_effect_functions,
            );
        }
        output
    }

    fn evaluation_detail(&self) -> &str {
        self.evaluation_detail.as_deref().unwrap_or_else(|| {
            self.unsupported_analysis
                .iter()
                .find_map(|value| value.strip_prefix("governance:"))
                .unwrap_or("authored project authority is unavailable")
        })
    }
}

#[derive(Clone, Copy)]
enum AuditHumanView {
    RawAudit,
    ProgressiveCheck,
    FindingInventory,
}

/// Standard identity reported by an audit.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
struct AuditStandard {
    id: String,
    edition: String,
    status: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
struct AuditGovernance {
    project_authority: ProjectGovernanceState,
    standard_authority: String,
    declared_source_owners: usize,
    analysis_source_owners: usize,
    observed_tests: usize,
    tests_missing_stable_id: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
struct AuditObservationSummary {
    files: usize,
    rust_sources: usize,
    psm_symbols: usize,
    source_artifacts: usize,
    state_effect_functions: usize,
}

/// Overall evaluated-rule outcome, excluding explicitly unsupported rules.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum AuditOutcome {
    Pass,
    Fail,
    Missing,
}

/// Stable audit rule counts.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct AuditSummary {
    rules_evaluated: usize,
    passed: usize,
    failed: usize,
    unsupported: usize,
    not_applicable: usize,
}

impl AuditSummary {
    /// Returns actually evaluated rule count.
    #[must_use]
    pub const fn rules_evaluated(&self) -> usize {
        self.rules_evaluated
    }

    /// Returns evaluated pass count.
    #[must_use]
    pub const fn passed(&self) -> usize {
        self.passed
    }

    /// Returns evaluated failure count.
    #[must_use]
    pub const fn failed(&self) -> usize {
        self.failed
    }

    /// Returns applicable unsupported rule count.
    #[must_use]
    pub const fn unsupported(&self) -> usize {
        self.unsupported
    }

    /// Returns rules without a governed subject in this snapshot.
    #[must_use]
    pub const fn not_applicable(&self) -> usize {
        self.not_applicable
    }
}

/// Audits one repository root using only its declared model and stabilized facts.
///
/// # Errors
///
/// Returns [`AuditError`] for invalid/missing declarations, unstable or
/// inconsistent snapshot inputs, analyzer failure, or rule-evaluation failure.
pub fn audit_repository(root: impl AsRef<Path>) -> Result<AuditResult, AuditError> {
    let root = root.as_ref();
    let prepared = prepare_analysis(root)?;
    if prepared.project_state == ProjectGovernanceState::Declared && prepared.ccg().is_some() {
        let prepared = prepare_audit_from_analysis(root, prepared)?;
        return audit_repository_with_prepared(root, &prepared, true).map(|(audit, _, _)| audit);
    }
    observation_only_audit(&prepared)
}

#[derive(Clone, Copy)]
struct GoProgramSelection<'a> {
    receipt: &'a GoNativeWorkspaceObservation,
    ownerships: &'a [SourceOwnership],
    tests: &'a [GoSelectedTestInventory],
}

fn conformance_ownerships<'a>(
    rust: &'a [SourceOwnership],
    go: Option<GoProgramSelection<'_>>,
) -> std::borrow::Cow<'a, [SourceOwnership]> {
    match go {
        None => std::borrow::Cow::Borrowed(rust),
        Some(selected) => {
            std::borrow::Cow::Owned(rust.iter().chain(selected.ownerships).cloned().collect())
        }
    }
}

/// Audits one exact repository state with an explicitly pinned Go workspace host.
///
/// The selected workspace receipt contributes verified source profiles and
/// positive Implementation Observation edges to the same ordinary Snapshot
/// evaluation as Rust. A selected finding-lifecycle audit uses the same
/// verified facts through the shared certification semantic stack. Go-dependent
/// semantic rules remain unsupported until the complete Go PSM and rule inputs
/// are available. This entry point does not issue a Go certificate.
///
/// # Errors
/// Refuses absent or invalid authority, stale source, unsupported Go context,
/// and an incompatible worker response.
pub fn audit_repository_with_go_workspace(
    root: &Path,
    selected: GoWorkspaceSelection<'_>,
    build_context: GoBuildContext,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
) -> Result<AuditResult, AuditError> {
    audit_repository_with_go_workspace_version(root, selected, build_context, collector, launch, 4)
}

/// Audits one exact repository with verified Go v5 caller facts in PSM v7.
///
/// # Errors
/// Refuses mismatched source, host, ownership, or worker facts.
pub fn audit_repository_with_go_workspace_v5(
    root: &Path,
    selected: GoWorkspaceSelection<'_>,
    build_context: GoBuildContext,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
) -> Result<AuditResult, AuditError> {
    audit_repository_with_go_workspace_version(root, selected, build_context, collector, launch, 5)
}

/// Audits one exact repository with receiver-qualified Go v6 evidence in PSM v8.
///
/// # Errors
/// Refuses mismatched source, host, ownership, or worker facts.
pub fn audit_repository_with_go_workspace_v6(
    root: &Path,
    selected: GoWorkspaceSelection<'_>,
    build_context: GoBuildContext,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
) -> Result<AuditResult, AuditError> {
    audit_repository_with_go_workspace_version(root, selected, build_context, collector, launch, 6)
}

/// Audits every selected Go library package in one pinned v7 workspace.
///
/// # Errors
/// Refuses incomplete package coverage, mismatched source, host, or worker facts.
pub fn audit_repository_with_go_workspace_v7(
    root: &Path,
    selected: GoWorkspaceSelection<'_>,
    build_context: GoBuildContext,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
) -> Result<AuditResult, AuditError> {
    audit_repository_with_go_workspace_version(root, selected, build_context, collector, launch, 7)
}

/// Audits every selected Go library package in one pinned v8 workspace.
///
/// # Errors
/// Refuses incomplete package coverage, mismatched source, host, or worker facts.
pub fn audit_repository_with_go_workspace_v8(
    root: &Path,
    selected: GoWorkspaceSelection<'_>,
    build_context: GoBuildContext,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
) -> Result<AuditResult, AuditError> {
    audit_repository_with_go_workspace_version(root, selected, build_context, collector, launch, 8)
}

fn prepare_selected_go_workspace_audit<'a>(
    root: &'a Path,
    selected: GoWorkspaceSelection<'_>,
    build_context: GoBuildContext,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
    version: u16,
) -> Result<
    (
        crate::go_observation::GoWorkspaceSnapshotEvidence<'a>,
        PreparedAudit,
        NativeArtifactProjection,
    ),
    AuditError,
> {
    let evidence = observe_go_workspace_snapshot_evidence_version(
        root,
        selected,
        build_context,
        collector,
        launch,
        version,
    )
    .map_err(|error| AuditError::InputMismatch(error.to_string().into()))?;
    let analysis = prepare_analysis(root)?;
    let authority = prepared_authority_binding(&analysis)?.digest();
    if analysis.observed_files.digest() != evidence.source.view.digest()
        || analysis.source_manifest.entries_digest()
            != evidence.source.binding.source_manifest_digest
        || analysis.source_identity != evidence.source.binding.source_fingerprint
        || authority != evidence.source.binding.authority_digest
    {
        return Err(AuditError::InputMismatch(
            "Go workspace receipt and ordinary Snapshot differ".into(),
        ));
    }
    if evidence
        .observed
        .as_ref()
        .is_some_and(|observed| observed.snapshot_fingerprint() != analysis.source_identity)
    {
        return Err(AuditError::InputMismatch(
            "Go implementation facts differ from the captured source".into(),
        ));
    }
    let binding = NativeRegionContext {
        actual: true,
        view: &analysis.observed_files,
        manifest_ref: analysis.source_manifest.entries_digest(),
        authority_ref: &authority,
    };
    let native = workspace_artifacts(&binding, &evidence.receipt, &[])?;
    let prepared = prepare_audit_from_analysis(root, analysis)?;
    Ok((evidence, prepared, native))
}

fn workspace_artifacts(
    binding: &NativeRegionContext<'_>,
    receipt: &GoNativeWorkspaceObservation,
    inventories: &[GoSelectedTestInventory],
) -> Result<NativeArtifactProjection, AuditError> {
    let selected_files = receipt
        .selected_source_paths()
        .map(|path| NativeSourceArtifactInput {
            path,
            receipt: NativeRegionInput::GoWorkspace(receipt),
        })
        .collect::<Vec<_>>();
    let mut projection =
        selected_native_source_observations_with_tests(binding, &selected_files, inventories)
            .map_err(|error| AuditError::InputMismatch(error.to_string().into()))?;
    for (path, digest) in receipt.inactive_generated_sources() {
        if binding
            .view
            .bytes(path)
            .is_none_or(|bytes| crate::affected_analysis::sha256(bytes) != digest)
        {
            return Err(AuditError::InputMismatch(
                "Generated source differs from the observed file".into(),
            ));
        }
        projection.generated.push(GeneratedSource::new(path, None));
    }
    Ok(projection)
}

/// Uses the selected Go worker protocol with the shared Snapshot pipeline.
///
/// # Errors
/// Refuses unknown protocols, mismatched source or invalid worker evidence.
pub fn audit_repository_with_go_workspace_version(
    root: &Path,
    selected: GoWorkspaceSelection<'_>,
    build_context: GoBuildContext,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
    version: u16,
) -> Result<AuditResult, AuditError> {
    let (evidence, prepared, native) = prepare_selected_go_workspace_audit(
        root,
        selected,
        build_context,
        collector,
        launch,
        version,
    )?;
    let result = audit_repository_with_prepared_selected(
        root,
        &prepared,
        true,
        true,
        evidence.observed.as_ref(),
        (version >= 5).then_some(GoProgramSelection {
            receipt: &evidence.receipt,
            ownerships: &evidence.native_ownerships,
            tests: &[],
        }),
        &native,
    )?
    .0;
    evidence
        .source
        .revalidate()
        .map_err(native_program_capture_error)?;
    Ok(result)
}

pub use crate::state_view::{StateView, StateViewStatus};

/// Exact Go workspace source and authored module membership without execution.
///
/// This physical source guard supports native package discovery even when a
/// test-only directory prevents the production v8 workspace observer from
/// issuing a receipt. It does not itself establish selected package closure.
pub struct GoWorkspaceAuthoredSource<'a> {
    source: NativeSource<'a>,
    modules: Vec<crate::program_semantics::go_observation::GoWorkspaceAuthoredModule>,
}

impl<'a> GoWorkspaceAuthoredSource<'a> {
    /// Captures the exact physical source and derives strict workspace members.
    ///
    /// # Errors
    /// Refuses unavailable or changing source, invalid project authority, or
    /// unsupported workspace and module definitions.
    pub fn capture(root: &'a Path) -> Result<Self, AuditError> {
        Self::capture_with(root, NativeAuthorityScope::Observation)
    }

    /// Captures authored package inputs before native Test IDs are available.
    /// This validates structural authority only. The caller must resolve the
    /// selected declarations with `compile_repository_go_ccg` before execution.
    ///
    /// # Errors
    /// Rejects invalid authority, exclusions, source drift and unsupported layouts.
    pub fn capture_for_test_discovery(root: &'a Path) -> Result<Self, AuditError> {
        Self::capture_with(root, NativeAuthorityScope::TestDiscovery)
    }

    fn capture_with(root: &'a Path, scope: NativeAuthorityScope<'_>) -> Result<Self, AuditError> {
        let source =
            NativeSource::capture_with(root, "go", scope).map_err(go_execution_source_error)?;
        let modules =
            crate::program_semantics::go_observation::authored_workspace_modules(&source.view)
                .map_err(|error| AuditError::InputMismatch(error.to_string().into()))?;
        source.revalidate().map_err(go_execution_source_error)?;
        Ok(Self { source, modules })
    }

    /// Authored module roots and paths sorted by module path.
    #[must_use]
    pub fn modules(
        &self,
    ) -> &[crate::program_semantics::go_observation::GoWorkspaceAuthoredModule] {
        &self.modules
    }

    /// Exact physical source-view identity.
    #[must_use]
    pub fn source_view_digest(&self) -> &str {
        self.source.view.digest()
    }

    /// Authored authority identity selected with this source.
    #[must_use]
    pub fn authority_digest(&self) -> &str {
        &self.source.binding.authority_digest
    }

    /// Exact bytes selected by the native Snapshot source policy.
    #[must_use]
    pub fn source_files(&self) -> &BTreeMap<String, Vec<u8>> {
        self.source.view.files()
    }

    /// Rechecks unchanged source, authority and root directory identity.
    ///
    /// # Errors
    /// Refuses physical source drift or unavailable inputs.
    pub fn revalidate(&self) -> Result<(), AuditError> {
        self.source.revalidate().map_err(go_execution_source_error)
    }
}

/// Exact authored-policy source guard for a verified Go v8 workspace receipt.
///
/// This guard binds the receipt to the same source view and authority identity
/// used by native Snapshot observation. It must be revalidated after execution.
pub struct GoWorkspaceExecutionSource<'a> {
    source: NativeSource<'a>,
}

impl<'a> GoWorkspaceExecutionSource<'a> {
    /// Captures and binds a current project to an already verified v8 receipt.
    ///
    /// # Errors
    /// Refuses stale source, changed authority, or unavailable physical inputs.
    pub fn capture(
        root: &'a Path,
        receipt: &GoNativeWorkspaceObservation,
    ) -> Result<Self, AuditError> {
        if receipt.schema_version() != 8 || !receipt.is_observed() {
            return Err(AuditError::InputMismatch(
                "Go v8 workspace receipt required".into(),
            ));
        }
        let source = NativeSource::capture(root, "go").map_err(go_execution_source_error)?;
        if !receipt.matches_actual_source(source.view.digest(), &source.binding.authority_digest) {
            return Err(AuditError::InputMismatch(
                "Go workspace receipt differs from current source or authority".into(),
            ));
        }
        Ok(Self { source })
    }

    /// Current exact source-view identity used by the selected Snapshot.
    #[must_use]
    pub fn source_view_digest(&self) -> &str {
        self.source.view.digest()
    }

    /// Original selected authority identity bound to the same receipt.
    #[must_use]
    pub fn authority_digest(&self) -> &str {
        &self.source.binding.authority_digest
    }

    /// Exact bytes selected by the native Snapshot source policy.
    #[must_use]
    pub fn source_files(&self) -> &BTreeMap<String, Vec<u8>> {
        self.source.view.files()
    }

    /// Rechecks the exact physical source and root directory identity.
    ///
    /// # Errors
    /// Refuses any source change or unavailable physical input.
    pub fn revalidate(&self) -> Result<(), AuditError> {
        self.source.revalidate().map_err(go_execution_source_error)
    }
}

fn go_execution_source_error(error: NativeSourceError) -> AuditError {
    match error {
        NativeSourceError::Unavailable(detail) => AuditError::InputMismatch(detail.into()),
        NativeSourceError::Changed => {
            AuditError::InputMismatch("Go source changed during native execution".into())
        }
    }
}

/// Produces neutral declaration/assessment endpoints without running or inventing tests.
///
/// # Errors
/// Returns observation, analysis, serialization or structural reporting failures.
pub fn compile_repository_state_view(root: impl AsRef<Path>) -> Result<StateView, AuditError> {
    compile_repository_state_view_selected(root, None, None)
}

/// Assesses explicitly selected retained reports under caller-supplied host policy.
/// Importing never executes project code, authenticates a name or selects latest green.
///
/// # Errors
/// Refuses wrong bindings, substituted payloads, source drift and resource failures.
pub fn compile_repository_state_view_with_evidence(
    root: impl AsRef<Path>,
    selection: &crate::provider_inputs::EvidenceInputSet,
    policy: &mut crate::provider::ProviderAcceptancePolicy,
) -> Result<StateView, AuditError> {
    compile_repository_state_view_selected(root, Some((selection, policy)), None)
}

fn compile_repository_state_view_selected(
    root: impl AsRef<Path>,
    selection: Option<(
        &crate::provider_inputs::EvidenceInputSet,
        &mut crate::provider::ProviderAcceptancePolicy,
    )>,
    limits: Option<(usize, usize)>,
) -> Result<StateView, AuditError> {
    let root = root.as_ref();
    let (project, observation, files) = capture_resident_source(root, limits)?;
    let source_ref = certification_source_digest(&files);
    let analysis = match prepare_analysis_from_observed(project, observation, files, Some(&[])) {
        Ok(analysis) => analysis,
        Err(
            error @ (AuditError::Project(_)
            | AuditError::Profiles(_)
            | AuditError::ProjectAuthority(_)
            | AuditError::StandardManifestDiscovery(_)
            | AuditError::StandardManifestIndex(_)
            | AuditError::Standard(_)
            | AuditError::ContractState(_)
            | AuditError::ObservationPolicy(_)),
        ) => {
            return Ok(StateView {
                portable_evidence_graph: None,
                schema: "urn:fortress:derived:v3:state-view".into(),
                schema_version: 3,
                source_ref,
                status: StateViewStatus::Invalid,
                detail: Some(error.to_string()),
                application: None,
            });
        }
        Err(error) => return Err(error),
    };
    let mut view = empty_state_view(
        certification_source_digest(&analysis.observed_files),
        analysis.project_detail.clone(),
    );
    if analysis.project_state != ProjectGovernanceState::Declared
        || analysis.ccg().is_none()
        || !analysis.ownership_diagnostics.is_empty()
    {
        if analysis.project_state != ProjectGovernanceState::Absent {
            view.status = StateViewStatus::Invalid;
            if view.detail.is_none() {
                let mut reasons = analysis
                    .ccg_compilation
                    .violations()
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>();
                reasons.extend(
                    analysis
                        .ownership_diagnostics
                        .iter()
                        .map(|d| d.detail().to_owned()),
                );
                view.detail = Some(reasons.join("; "));
            }
        }
        return Ok(view);
    }
    let prepared = prepare_audit_from_analysis(root, analysis)?;
    let mut measurements = EvaluationPhaseRecorder::new();
    let stack = compile_transient_certification_stack(prepared, &mut measurements)?;
    finish_state_view(root, view, &stack, selection, limits)
}

fn empty_state_view(source_ref: String, detail: Option<String>) -> StateView {
    StateView {
        portable_evidence_graph: None,
        schema: "urn:fortress:derived:v3:state-view".into(),
        schema_version: 3,
        source_ref,
        status: StateViewStatus::Ungoverned,
        detail,
        application: None,
    }
}

/// Explicit provider selection with a host-owned policy. Fresh receipts
/// are consumed once, during assessment of this exact selected subject.
pub type ProviderSelection<'a> = (
    &'a crate::provider_inputs::EvidenceInputSet,
    &'a mut crate::provider::ProviderAcceptancePolicy,
);
type SelectedApplicationInputs<'a> = Option<(&'a Path, ProviderSelection<'a>)>;

fn assess_selected_application(
    stack: &CertificationSemanticStack,
    projections: &BTreeMap<String, String>,
    selection: SelectedApplicationInputs<'_>,
    limits: Option<(usize, usize)>,
) -> Result<crate::application::ApplicationAssessment, AuditError> {
    if let Some((root, (selection, policy))) = selection {
        let imported = crate::evidence_ingest::load_selected_provider_inputs(root, selection)
            .map_err(|e| AuditError::ContractState(e.to_string().into()))?;
        let application = application_from_stack_with_inputs(
            stack,
            projections,
            Some((selection, &imported, policy)),
        )?;
        let (_, _, after) = capture_resident_source(root, limits)?;
        if after != stack.observed_files {
            return Err(AuditError::ContractState(
                "source changed during provider assessment".into(),
            ));
        }
        let replay = crate::evidence_ingest::load_selected_provider_inputs(root, selection)
            .map_err(|e| AuditError::ContractState(e.to_string().into()))?;
        if replay != imported {
            return Err(AuditError::ContractState(
                "provider inputs changed during assessment".into(),
            ));
        }
        Ok(application)
    } else {
        application_from_stack(stack, projections)
    }
}

fn finish_state_view(
    root: &Path,
    mut view: StateView,
    stack: &CertificationSemanticStack,
    selection: Option<(
        &crate::provider_inputs::EvidenceInputSet,
        &mut crate::provider::ProviderAcceptancePolicy,
    )>,
    limits: Option<(usize, usize)>,
) -> Result<StateView, AuditError> {
    let (_, projections) = certification_artifacts(stack)?;
    let application = assess_selected_application(
        stack,
        &projections,
        selection.map(|inputs| (root, inputs)),
        limits,
    )?;
    view.status = match application.assessment.decision {
        crate::assessment::AssessmentDecision::Satisfied => StateViewStatus::Complete,
        crate::assessment::AssessmentDecision::NotSatisfied => StateViewStatus::Negative,
        crate::assessment::AssessmentDecision::NotEvaluable => StateViewStatus::Partial,
        crate::assessment::AssessmentDecision::Invalid => StateViewStatus::Invalid,
    };
    view.portable_evidence_graph = Some(application_portable_graph(stack, &application)?);
    view.application = Some(application);
    Ok(view)
}

fn application_portable_graph(
    stack: &CertificationSemanticStack,
    application: &crate::application::ApplicationAssessment,
) -> Result<crate::certification::EvidenceGraph, AuditError> {
    let audit = portable_audit(stack)?;
    crate::certification::application_replay_graph(
        application,
        crate::certification::StandardIdentity {
            id: stack.standard.id().into(),
            edition: stack.standard.edition().into(),
        },
        &stack.portable_authority,
        &audit,
    )
    .map_err(AuditError::Certification)
}

fn portable_audit(stack: &CertificationSemanticStack) -> Result<serde_json::Value, AuditError> {
    let mut audit = serde_json::to_value(&stack.audit)
        .map_err(CertificationError::Json)
        .map_err(AuditError::Certification)?;
    let mut references = BTreeMap::<String, BTreeSet<String>>::new();
    let mut observations = BTreeMap::new();
    let mut reference_count = 0usize;
    let mut omitted_count = 0usize;
    let mut trace_bytes = 0usize;
    for module in stack.semantic_conformance.model().modules() {
        let mut needed = BTreeSet::new();
        for conclusion in module.conclusions() {
            let evaluation = conclusion.evaluation();
            for finding in evaluation.findings() {
                for partition in evaluation.supported_partitions() {
                    let admitted = partition
                        .observation_refs()
                        .len()
                        .min(50_000 - reference_count);
                    let selected = &partition.observation_refs()[..admitted];
                    references
                        .entry(finding.clone())
                        .or_default()
                        .extend(selected.iter().cloned());
                    needed.extend(selected.iter().cloned());
                    reference_count += admitted;
                    omitted_count += partition.observation_refs().len() - admitted;
                }
            }
        }
        if needed.is_empty() {
            continue;
        }
        for observation in module.observations() {
            let id = observation.evidence_ref();
            if needed.contains(&id) && observations.len() < 10_000 {
                let mut value = serde_json::to_value(observation)
                    .map_err(CertificationError::Json)
                    .map_err(AuditError::Certification)?;
                value["call_chain_display"] = serde_json::json!(
                    observation
                        .call_chain()
                        .iter()
                        .map(|symbol| stack
                            .semantic_conformance
                            .symbol_display_name(symbol)
                            .unwrap_or(symbol))
                        .collect::<Vec<_>>()
                );
                let bytes = serde_json::to_vec(&value)
                    .map_err(CertificationError::Json)
                    .map_err(AuditError::Certification)?
                    .len();
                if trace_bytes + bytes <= 16 * 1024 * 1024 {
                    trace_bytes += bytes;
                    observations.insert(id, value);
                }
            }
        }
    }
    let missing = references
        .values()
        .flatten()
        .filter(|r| !observations.contains_key(*r))
        .cloned()
        .collect::<BTreeSet<_>>();
    let traces = references
        .into_iter()
        .map(|(finding, refs)| {
            (
                finding,
                refs.iter()
                    .filter_map(|r| observations.get(r).cloned())
                    .collect::<Vec<_>>(),
            )
        })
        .collect::<BTreeMap<_, _>>();
    audit["portable_traces"] = serde_json::json!(traces);
    audit["portable_trace_losses"] = serde_json::json!({"missing_observation_refs":missing,"omitted_reference_count":omitted_count,
        "scope":"BOUNDED_PRESENTATION_ONLY_ORIGINAL_PROOF_ALTERNATIVES_REMAIN_IN_DECLARATION"});
    Ok(audit)
}

/// Go-specific CCG preparation from exact independently observed Test declarations.
///
/// This is a source-bound semantic input for later Snapshot and Certification
/// evaluation, not a certification result or native execution claim.
pub struct RepositoryGoCcgPreparation {
    ccg: ContractCoherencyGraph,
    selected_go_tests: Vec<CcgObservedTestFact>,
    rust_tests: Vec<crate::rust_test_analyzer::RustTestFact>,
    source: CertificationSourceIdentity,
    source_view_digest: String,
    authority_digest: String,
}

impl RepositoryGoCcgPreparation {
    fn analysis(&self, root: &Path) -> Result<PreparedAnalysis, AuditError> {
        prepare_analysis_with_tests(root, &self.selected_go_tests)
    }

    /// Select Cargo declarations independently from the same mixed Snapshot.
    /// The completed suite must still match the final rebuilt inventory.
    #[must_use]
    pub fn rust_test_inventory(
        &self,
    ) -> (
        CertificationSourceIdentity,
        Vec<crate::rust_test_analyzer::RustTestFact>,
    ) {
        let identity = rust_inventory(self.source.digest.clone(), &self.rust_tests);
        let enabled = self
            .rust_tests
            .iter()
            .filter(|test| test.eligibility() == RustTestEligibility::Enabled)
            .cloned()
            .collect();
        (identity, enabled)
    }
    /// CCG compiled from governed Rust and selected Go Test declarations.
    #[must_use]
    pub const fn ccg(&self) -> &ContractCoherencyGraph {
        &self.ccg
    }
    /// Exact ordinary Certification subject and selected Go Test inventory.
    #[must_use]
    pub const fn source(&self) -> &CertificationSourceIdentity {
        &self.source
    }
    /// Physical Snapshot `SourceView` identity.
    #[must_use]
    pub fn source_view_digest(&self) -> &str {
        &self.source_view_digest
    }
    /// Authored authority identity.
    #[must_use]
    pub fn authority_digest(&self) -> &str {
        &self.authority_digest
    }
}

/// Compiles a Go CCG from current authored source and selected native Test facts.
///
/// # Errors
/// Refuses source drift, a substituted inventory, incomplete governance, or
/// invalid contract and ownership relationships.
pub fn compile_repository_go_ccg(
    root: &Path,
    facts: &[crate::go_test_analyzer::GoTestGovernanceFact],
    expected: &CertificationSourceIdentity,
    expected_source_view: &str,
    expected_authority: &str,
) -> Result<RepositoryGoCcgPreparation, AuditError> {
    let physical = GoWorkspaceAuthoredSource::capture_for_test_discovery(root)?;
    if physical.source_view_digest() != expected_source_view
        || physical.authority_digest() != expected_authority
        || !expected.ignored_test_ids.is_empty()
        || facts.is_empty()
    {
        return Err(AuditError::InputMismatch(
            "Go CCG source or inventory differs".into(),
        ));
    }
    let mut observed = Vec::with_capacity(facts.len());
    for fact in facts {
        let bytes = physical.source_files().get(fact.path()).ok_or_else(|| {
            AuditError::InputMismatch(format!("Go Test source is absent: {}", fact.path()).into())
        })?;
        if format!("sha256:{:x}", Sha256::digest(bytes)) != fact.source_digest() {
            return Err(AuditError::InputMismatch(
                format!("Go Test source differs: {}", fact.path()).into(),
            ));
        }
        observed.push(fact.governed_fact().ok_or_else(|| {
            AuditError::InputMismatch(format!("Go Test lacks governance: {}", fact.name()).into())
        })?);
    }
    let mut ids = observed
        .iter()
        .map(|fact| fact.id().to_owned())
        .collect::<Vec<_>>();
    ids.sort();
    if ids.windows(2).any(|pair| pair[0] == pair[1])
        || ids != expected.eligible_test_ids
        || test_inventory_digest(&ids, &[]) != expected.test_inventory_digest
    {
        return Err(AuditError::InputMismatch(
            "Go CCG Test inventory differs".into(),
        ));
    }
    let analysis = prepare_analysis_with_tests(root, &observed)?;
    let source_digest = certification_source_digest(&analysis.observed_files);
    if source_digest != expected.digest
        || source_digest != certification_source_digest(physical.source_files())
    {
        return Err(AuditError::InputMismatch(
            "Go CCG ordinary source differs".into(),
        ));
    }
    let prepared = prepare_audit_from_analysis(root, analysis)?;
    let compilation = prepared.ccg_compilation;
    let ccg = compilation.graph().cloned().ok_or_else(|| {
        AuditError::ContractState(
            compilation
                .violations()
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("; ")
                .into(),
        )
    })?;
    physical.revalidate()?;
    Ok(RepositoryGoCcgPreparation {
        ccg,
        selected_go_tests: observed,
        rust_tests: prepared.rust_tests,
        source: expected.clone(),
        source_view_digest: expected_source_view.into(),
        authority_digest: expected_authority.into(),
    })
}

/// Compiles the canonical CCG for a stabilized repository input set.
///
/// The same orchestration path used by [`audit_repository`] supplies standard,
/// contract, containment, and observed Rust verification facts. Independent
/// implementation observation is deliberately omitted because source
/// realization is evidence compared with the CCG, never a CCG input. Other
/// audit rules are evaluated as a consistency guard, but their result is not
/// embedded in the graph.
///
/// # Errors
///
/// Returns [`AuditError`] for malformed or unstable repository state.
pub fn compile_repository_ccg(
    root: impl AsRef<Path>,
) -> Result<ContractCoherencyGraph, AuditError> {
    audit_repository_with_models(root.as_ref(), false).map(|(_, ccg, _)| ccg)
}

/// Compiles the canonical Intended BFG for one stabilized repository.
///
/// The graph is derived from the same immutable CCG and standard interpretation
/// used by [`audit_repository`]; observed implementation facts never enter it.
///
/// # Errors
///
/// Returns [`AuditError`] for malformed, unstable, or incoherent repository state.
pub fn compile_repository_bfg(
    root: impl AsRef<Path>,
) -> Result<IntendedBehavioralFlowGraph, AuditError> {
    audit_repository_with_models(root.as_ref(), false).map(|(_, _, bfg)| bfg)
}

fn snapshot_references(
    ccg: &ContractCoherencyGraph,
    files: &BTreeMap<String, Vec<u8>>,
    edition: &str,
    ownerships: &[SourceOwnership],
) -> Result<ReferenceResolutionEvaluation, ReferenceResolutionError> {
    let owners = ownerships
        .iter()
        .filter(|owner| owner.basis() == SourceOwnershipBasis::LogicalPathBinding)
        .map(|owner| (owner.source_path(), owner.owner()))
        .collect();
    evaluate_reference_resolution_with_owners(ccg, files, edition, &owners)
}

/// Compiles the canonical CCG-bound component reference resolution projection.
///
/// The projection maps stable identities to current repository locations and
/// evaluates only understood Markdown, Cargo, and Rust physical reference forms.
///
/// # Errors
///
/// Returns [`AuditError`] for malformed, unstable, or unresolvable repository state.
pub fn compile_repository_reference_resolution(
    root: impl AsRef<Path>,
) -> Result<ReferenceResolutionEvaluation, AuditError> {
    let prepared = prepare_audit(root.as_ref())?;
    let ccg = prepared
        .ccg_compilation
        .graph()
        .ok_or_else(|| AuditError::ContractState("prepared audit did not contain a CCG".into()))?;
    snapshot_references(
        ccg,
        &prepared.observed_files,
        prepared.standard.bundle.edition(),
        &prepared.native_source_ownerships,
    )
    .map_err(AuditError::ReferenceResolution)
}

/// Compiles the canonical snapshot-bound Rust Program Semantic Model.
///
/// Program facts remain independent of the CCG and Intended BFG. The CCG is
/// consulted only for physical Module ownership and Testing classification,
/// while Implementation Observation supplies the broader dependency projection
/// used for analyzer-coherency validation.
///
/// # Errors
///
/// Returns [`AuditError`] for malformed or unstable repository state, source
/// analysis failure, or disagreement between supported source analyzers.
pub fn compile_repository_psm(root: impl AsRef<Path>) -> Result<ProgramSemanticModel, AuditError> {
    let prepared = prepare_analysis(root.as_ref())?;
    compile_prepared_rust_program(&prepared)
}

/// Compiles the ordinary PSM from one pinned Go v5 workspace and Rust source.
///
/// The source, host, ownership, and positive implementation edges must agree
/// with the stabilized Snapshot. Native graph uncertainty remains explicit.
///
/// # Errors
/// Refuses changed source, missing authority, unsupported worker context, or
/// disagreement between semantic calls and Implementation Observation.
pub fn compile_repository_psm_with_go_workspace_v5(
    root: &Path,
    selected: GoWorkspaceSelection<'_>,
    build_context: GoBuildContext,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
) -> Result<ProgramSemanticModel, AuditError> {
    compile_repository_psm_with_go_workspace_version(
        root,
        selected,
        build_context,
        collector,
        launch,
        5,
    )
}

/// Compiles a receiver-qualified v8 PSM from one pinned Go v6 workspace.
///
/// # Errors
/// Refuses changed source, missing authority, unsupported worker context, or
/// disagreement between semantic calls and Implementation Observation.
pub fn compile_repository_psm_with_go_workspace_v6(
    root: &Path,
    selected: GoWorkspaceSelection<'_>,
    build_context: GoBuildContext,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
) -> Result<ProgramSemanticModel, AuditError> {
    compile_repository_psm_with_go_workspace_version(
        root,
        selected,
        build_context,
        collector,
        launch,
        6,
    )
}

/// Compiles a v9 PSM with every selected Go library package in one workspace.
///
/// # Errors
/// Refuses incomplete source or package coverage, invalid host, or graph disagreement.
pub fn compile_repository_psm_with_go_workspace_v7(
    root: &Path,
    selected: GoWorkspaceSelection<'_>,
    build_context: GoBuildContext,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
) -> Result<ProgramSemanticModel, AuditError> {
    compile_repository_psm_with_go_workspace_version(
        root,
        selected,
        build_context,
        collector,
        launch,
        7,
    )
}

/// Compiles a v10 PSM with compiler-bound Go source declarations.
///
/// # Errors
/// Refuses incomplete source or package coverage, invalid host, or graph disagreement.
pub fn compile_repository_psm_with_go_workspace_v8(
    root: &Path,
    selected: GoWorkspaceSelection<'_>,
    build_context: GoBuildContext,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
) -> Result<ProgramSemanticModel, AuditError> {
    compile_repository_psm_with_go_workspace_version(
        root,
        selected,
        build_context,
        collector,
        launch,
        8,
    )
}

/// Compiles the shared program model with compiler-typed standard imports.
///
/// # Errors
/// Refuses unverified exports, source drift, or inconsistent dependency evidence.
pub fn compile_repository_psm_with_go_workspace_v9(
    root: &Path,
    selected: GoWorkspaceSelection<'_>,
    build_context: GoBuildContext,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
) -> Result<ProgramSemanticModel, AuditError> {
    compile_repository_psm_with_go_workspace_version(
        root,
        selected,
        build_context,
        collector,
        launch,
        9,
    )
}

/// Uses the selected Go worker protocol with the shared Snapshot pipeline.
///
/// # Errors
/// Refuses unknown protocols, mismatched source or invalid worker evidence.
pub fn compile_repository_psm_with_go_workspace_version(
    root: &Path,
    selected: GoWorkspaceSelection<'_>,
    build_context: GoBuildContext,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
    version: u16,
) -> Result<ProgramSemanticModel, AuditError> {
    with_workspace_program(
        root,
        selected,
        build_context,
        collector,
        launch,
        version,
        |_, psm| Ok(psm),
    )
}

/// Analyze the selected Go workspace and ordinary Rust inputs in one source view.
///
/// # Errors
/// Refuses incomplete selections, stale source, invalid worker evidence or contracts.
pub fn compile_repository_state_effect_with_go_workspace_version(
    root: &Path,
    selected: GoWorkspaceSelection<'_>,
    build_context: GoBuildContext,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
    version: u16,
) -> Result<StateEffectAnalysisEvaluation, AuditError> {
    require_complete_workspace(version)?;
    with_workspace_program(
        root,
        selected,
        build_context,
        collector,
        launch,
        version,
        |prepared, psm| analyze_observation_state_effect(prepared, &psm),
    )
}

/// Projects the ordinary policy over the registered compiler graph.
///
/// # Errors
/// Rejects incomplete workspaces and invalid contracts, policy or source evidence.
pub fn compile_repository_information_flow_with_go_workspace_version(
    root: &Path,
    selected: GoWorkspaceSelection<'_>,
    build_context: GoBuildContext,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
    version: u16,
) -> Result<InformationFlowEvaluation, AuditError> {
    require_complete_workspace(version)?;
    with_workspace_program(
        root,
        selected,
        build_context,
        collector,
        launch,
        version,
        |prepared, psm| {
            let (contracts, semantic) = analyze_prepared_domains(prepared, &psm)?;
            let effects = analyze_prepared_effects(prepared, &psm, &contracts, &semantic)?;
            analyze_prepared_flow(
                &prepared.observed_files,
                &prepared.profiles,
                prepared.standard.bundle.edition(),
                &psm,
                &semantic,
                &effects,
                &contracts,
            )
            .map(|(_, flow)| flow)
        },
    )
}

/// Derives ordinary domain checks from the same selected graph as state analysis.
///
/// # Errors
/// Rejects incomplete registrations, changed source and inconsistent contracts.
pub fn compile_repository_semantic_with_go_workspace_version(
    root: &Path,
    selected: GoWorkspaceSelection<'_>,
    build_context: GoBuildContext,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
    version: u16,
) -> Result<SemanticAnalysisEvaluation, AuditError> {
    require_complete_workspace(version)?;
    with_workspace_program(
        root,
        selected,
        build_context,
        collector,
        launch,
        version,
        |prepared, psm| analyze_prepared_domains(prepared, &psm).map(|(_, semantic)| semantic),
    )
}

fn require_complete_workspace(version: u16) -> Result<(), AuditError> {
    if !(8..=9).contains(&version) {
        return Err(AuditError::InputMismatch(
            "complete Go workspace required".into(),
        ));
    }
    Ok(())
}

fn with_workspace_program<T>(
    root: &Path,
    selected: GoWorkspaceSelection<'_>,
    build_context: GoBuildContext,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
    version: u16,
    project: impl FnOnce(&PreparedAnalysis, ProgramSemanticModel) -> Result<T, AuditError>,
) -> Result<T, AuditError> {
    if !(5..=9).contains(&version) {
        return Err(AuditError::InputMismatch(
            "unsupported Go graph protocol".into(),
        ));
    }
    let evidence = observe_go_workspace_snapshot_evidence_version(
        root,
        selected,
        build_context,
        collector,
        launch,
        version,
    )
    .map_err(|error| AuditError::InputMismatch(error.to_string().into()))?;
    let analysis = prepare_analysis(root)?;
    let authority = prepared_authority_binding(&analysis)?.digest();
    if analysis.observed_files.digest() != evidence.source.view.digest()
        || analysis.source_manifest.entries_digest()
            != evidence.source.binding.source_manifest_digest
        || analysis.source_identity != evidence.source.binding.source_fingerprint
        || authority != evidence.source.binding.authority_digest
    {
        return Err(AuditError::InputMismatch(
            "Go workspace receipt and ordinary PSM Snapshot differ".into(),
        ));
    }
    let prepared = prepare_audit_from_analysis(root, analysis.clone())?;
    let observation_input = analysis_implementation_input(&analysis);
    let rust = observe_rust_implementation(&observation_input)
        .map_err(AuditError::ImplementationObservation)?;
    let observed =
        merge_implementation_observations(&prepared.snapshot, rust, evidence.observed.as_ref());
    let psm = compile_analysis_psm(&analysis, observation_input, &observed)?;
    let edges = observed
        .module_dependencies()
        .iter()
        .map(|edge| {
            (
                edge.source_module().to_owned(),
                edge.target_module().to_owned(),
            )
        })
        .collect::<BTreeSet<_>>();
    let psm = psm
        .with_go_workspace_graph(&evidence.receipt, &evidence.native_ownerships, &edges)
        .map_err(AuditError::ProgramSemantics)?;
    let result = project(&analysis, psm)?;
    evidence
        .source
        .revalidate()
        .map_err(native_program_capture_error)?;
    Ok(result)
}

fn compile_prepared_rust_program(
    prepared: &PreparedAnalysis,
) -> Result<ProgramSemanticModel, AuditError> {
    let observation_input = analysis_implementation_input(prepared);
    let observed = observe_rust_implementation(&observation_input)
        .map_err(AuditError::ImplementationObservation)?;
    compile_analysis_psm(prepared, observation_input, &observed)
}

/// Resolves a verified machine-local cache and complete semantic dependency
/// key for one canonical repository projection.
///
/// Key construction stabilizes repository observation but does not run the
/// requested semantic generator. Cache state is an optimization only; callers
/// must recompute whenever verified current bytes are unavailable.
///
/// # Errors
///
/// Returns [`AuditError`] when repository observation, Standard resolution, or
/// dependency-key construction fails.
pub fn prepare_repository_projection_cache(
    root: impl AsRef<Path>,
    kind: ProjectionKind,
) -> Result<RepositoryProjectionCache, AuditError> {
    let root = root.as_ref().to_path_buf();
    let prepared = prepare_analysis(&root)?;
    let project = prepared.project_id().map_or_else(
        || {
            format!(
                "repository-{}",
                prepared
                    .source_identity
                    .trim_start_matches("sha256:")
                    .chars()
                    .take(16)
                    .collect::<String>()
            )
        },
        str::to_owned,
    );
    let dependencies = projection_dependencies(&prepared, kind)?;
    let key = ProjectionCacheKey::new(
        kind,
        format!("fortress-core/{}", kind.as_str()),
        projection_generator_version(kind),
        dependencies,
    )
    .map_err(|error| AuditError::AffectedAnalysis(error.to_string().into()))?;
    let cache = IncrementalProjectionCache::from_environment(project)
        .map_err(|error| AuditError::AffectedAnalysis(error.to_string().into()))?;
    Ok(RepositoryProjectionCache {
        root,
        prepared,
        cache,
        key,
    })
}

/// Compiles the canonical affected dependency graph for one exact repository
/// snapshot from existing observation and semantic authorities.
///
/// Invalid authored governance does not prevent source, symbol, call, or
/// effect observation. Module conformance units exist only where declared
/// Module authority resolves.
///
/// # Errors
///
/// Returns [`AuditError`] for unstable observation or an invalid supported
/// semantic input.
pub fn compile_repository_affected_snapshot(
    root: impl AsRef<Path>,
) -> Result<AffectedSnapshot, AuditError> {
    let prepared = prepare_analysis(root.as_ref())?;
    let observation_input = analysis_implementation_input(&prepared);
    let observed = observe_rust_implementation(&observation_input)
        .map_err(AuditError::ImplementationObservation)?;
    let psm = compile_analysis_psm(&prepared, observation_input, &observed)?;
    let state_effect = analyze_observation_state_effect(&prepared, &psm)?;
    let semantic_conformance = prepared
        .ccg()
        .filter(|_| prepared.project_state == ProjectGovernanceState::Declared)
        .map(|ccg| {
            let realization =
                reconcile_implementation(ccg, &observed, prepared.standard.bundle.edition())
                    .map_err(EvaluationError::Finding)
                    .map_err(AuditError::Evaluation)?;
            evaluate_semantic_conformance(
                ccg,
                &psm,
                state_effect.model(),
                &realization,
                &prepared.ownerships,
                prepared.standard.bundle.edition(),
            )
            .map_err(AuditError::SemanticConformance)
        })
        .transpose()?;
    build_affected_snapshot(
        &prepared,
        &psm,
        &state_effect,
        semantic_conformance.as_ref(),
    )
}

/// Compares two repository roots as exact affected dependency snapshots.
///
/// This surface answers recomputation impact only. It does not ascribe
/// historical governance meaning to the two snapshots.
///
/// # Errors
///
/// Returns [`AuditError`] if either exact dependency snapshot cannot compile.
pub fn compile_repository_affected_analysis(
    current_root: impl AsRef<Path>,
    previous_root: impl AsRef<Path>,
) -> Result<AffectedAnalysis, AuditError> {
    let previous = compile_repository_affected_snapshot(previous_root)?;
    let current = compile_repository_affected_snapshot(current_root)?;
    Ok(analyze_affected(&previous, &current))
}

/// Compiles affected-analysis dependencies from a verified complete Go
/// workspace and the coexisting Rust projection for one exact source state.
///
/// Go source, symbols and calls participate in invalidation. Native effect
/// summaries and semantic conformance remain absent until qualified.
///
/// # Errors
/// Refuses changed source, incomplete Go observation or invalid semantic input.
pub fn compile_repository_affected_snapshot_with_go_workspace_v7(
    root: &Path,
    selected: GoWorkspaceSelection<'_>,
    build_context: GoBuildContext,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
) -> Result<AffectedSnapshot, AuditError> {
    compile_repository_affected_snapshot_with_go_workspace_version(
        root,
        selected,
        build_context,
        collector,
        launch,
        7,
    )
}

/// Compiles affected dependencies from a complete, pinned Go v8 workspace.
///
/// Compiler-bound type, constant and variable declarations participate as
/// stable semantic units alongside executable Go symbols and call sites.
///
/// # Errors
/// Refuses changed source, incomplete Go observation or invalid semantic input.
pub fn compile_repository_affected_snapshot_with_go_workspace_v8(
    root: &Path,
    selected: GoWorkspaceSelection<'_>,
    build_context: GoBuildContext,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
) -> Result<AffectedSnapshot, AuditError> {
    compile_repository_affected_snapshot_with_go_workspace_version(
        root,
        selected,
        build_context,
        collector,
        launch,
        8,
    )
}

/// Uses the selected Go worker protocol with the shared Snapshot pipeline.
///
/// # Errors
/// Refuses unknown protocols, mismatched source or invalid worker evidence.
pub fn compile_repository_affected_snapshot_with_go_workspace_version(
    root: &Path,
    selected: GoWorkspaceSelection<'_>,
    build_context: GoBuildContext,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
    version: u16,
) -> Result<AffectedSnapshot, AuditError> {
    if !(7..=9).contains(&version) {
        return Err(AuditError::InputMismatch(
            "complete Go package inventory required".into(),
        ));
    }
    with_workspace_program(
        root,
        selected,
        build_context,
        collector,
        launch,
        version,
        |prepared, psm| {
            let state_effect = analyze_observation_state_effect(prepared, &psm)?;
            build_affected_snapshot(prepared, &psm, &state_effect, None)
        },
    )
}

/// Build dependency units from the same selected Test declarations and
/// semantic models as Snapshot Governance. No suite execution is inferred.
///
/// # Errors
/// Rejects inconsistent source, inventory, workspace or collector evidence.
pub fn compile_affected_snapshot_with_workspace_tests(
    root: &Path,
    go_ccg: &RepositoryGoCcgPreparation,
    toolchain: &str,
    test_inventories: &[GoSelectedTestInventory],
    workspace: GoCertificationWorkspace<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
    version: u16,
) -> Result<AffectedSnapshot, AuditError> {
    let analysis = go_ccg.analysis(root)?;
    with_selected_test_stack(
        analysis.clone(),
        root,
        go_ccg,
        toolchain,
        test_inventories,
        workspace,
        launch,
        version,
        &[],
        |stack, _| {
            build_affected_snapshot(
                &analysis,
                &stack.models.psm,
                &stack.models.state_effect,
                Some(&stack.semantic_conformance),
            )
        },
    )
}

/// Compiles and compares two complete, pinned Go workspace snapshots.
///
/// # Errors
/// Refuses either snapshot when its source or worker evidence is incomplete.
#[allow(clippy::too_many_arguments)]
pub fn compile_repository_affected_analysis_with_go_workspace_v7(
    current_root: &Path,
    current_selected: GoWorkspaceSelection<'_>,
    previous_root: &Path,
    previous_selected: GoWorkspaceSelection<'_>,
    build_context: GoBuildContext,
    collector: &GoCollectorPin<'_>,
    launch_current: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
    launch_previous: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
) -> Result<AffectedAnalysis, AuditError> {
    let previous = compile_repository_affected_snapshot_with_go_workspace_v7(
        previous_root,
        previous_selected,
        build_context.clone(),
        collector,
        launch_previous,
    )?;
    let current = compile_repository_affected_snapshot_with_go_workspace_v7(
        current_root,
        current_selected,
        build_context,
        collector,
        launch_current,
    )?;
    Ok(analyze_affected(&previous, &current))
}

/// Compiles the canonical language-neutral Source Artifact Model v1.
///
/// The compiler reuses Snapshot Governance's canonical source ownership and
/// edition-specific responsibility authority. Basic source-artifact observation does not depend
/// on a complete PSM; the registered Rust profile consumes Cargo and syntax
/// observations independently from call/type authority.
///
/// # Errors
///
/// Returns [`AuditError`] for invalid or unstable repository observation,
/// responsibility projection failure, or finding normalization failure.
pub fn compile_repository_source_artifact_model(
    root: impl AsRef<Path>,
) -> Result<SourceArtifactModel, AuditError> {
    let prepared = prepare_analysis(root.as_ref())?;
    compile_analysis_source_architecture(&prepared, None, &NativeArtifactProjection::default())
        .map(|value| value.model().clone())
}

/// Selects previously admitted actual-state callables for one captured program input.
///
/// The selection retains each language-specific producer context, admitted body,
/// and original authority. Its coverage extends only to the selected declarations
/// and their retained static observations. Runtime reachability remains unknown.
///
/// # Errors
/// Refuses missing, excessive or duplicate selection, incomplete original inputs,
/// and links issued against different source or authority.
pub fn select_repository_native_program<'a>(
    root: &Path,
    selected: &[&'a LinkedNativeCallable],
) -> Result<SelectedNativeProgram<'a>, AuditError> {
    check_native_program_population(selected)?;
    let source = NativeSource::capture(root, "Selected native program")
        .map_err(native_program_capture_error)?;
    let program = select_captured_native_program(&source, selected)?;
    source.revalidate().map_err(native_program_capture_error)?;
    Ok(program)
}

/// One language-specific conditional effect observation under the original source.
#[derive(Serialize)]
pub struct CapturedNativeEnvironmentObservation {
    source_path: String,
    #[serde(skip)]
    source_view_ref: String,
    #[serde(flatten)]
    projection: NativeEnvironmentProjection,
}

#[derive(Serialize)]
#[serde(tag = "language", content = "observation", rename_all = "lowercase")]
enum NativeEnvironmentProjection {
    Go(Box<crate::go_observation::ActualGoEnvironmentPolicyObservation>),
    Python(Box<crate::python_observation::HypotheticalPythonEnvironmentPolicyObservation>),
}

impl CapturedNativeEnvironmentObservation {
    fn evaluation_key(&self) -> &EvaluationKey {
        match &self.projection {
            NativeEnvironmentProjection::Go(receipt) => receipt.evaluation_key(),
            NativeEnvironmentProjection::Python(receipt) => receipt.evaluation_key(),
        }
    }
}

/// Ordinary Rust State and Effect Analysis and selected native original-source evidence.
#[derive(Serialize)]
pub struct ComposedEnvironmentAnalysis<'a> {
    source_view_ref: String,
    source_manifest_digest: String,
    authority_binding_digest: String,
    #[serde(skip)]
    rust: StateEffectAnalysisEvaluation,
    observations: Vec<&'a CapturedNativeEnvironmentObservation>,
}

impl ComposedEnvironmentAnalysis<'_> {
    /// Returns the existing canonical Rust State and Effect Analysis.
    #[must_use]
    pub const fn rust(&self) -> &StateEffectAnalysisEvaluation {
        &self.rust
    }
}

/// Source-site flow and finite returned-value sensitivity for one admitted callable.
#[derive(Serialize)]
pub struct SelectedNativeFlow<'a> {
    slot_ref: &'a str,
    source_site_flow: crate::information_flow::NativeScalarFlowObservation,
    returned_value_sensitivity: crate::semantic_analysis::NativeBooleanSensitivity,
}

/// Ordinary Rust information flow and selected native source-site flow over one original capture.
pub struct ComposedInformationFlow<'a> {
    program: ComposedProgramSemanticModel<'a>,
    rust: InformationFlowEvaluation,
    flows: Vec<SelectedNativeFlow<'a>>,
}

impl<'a> ComposedInformationFlow<'a> {
    /// Returns the existing Rust and selected native program identities.
    #[must_use]
    pub const fn program(&self) -> &ComposedProgramSemanticModel<'a> {
        &self.program
    }

    /// Returns the unchanged Rust information-flow evaluation.
    #[must_use]
    pub const fn rust(&self) -> &InformationFlowEvaluation {
        &self.rust
    }

    /// Returns per-occurrence native flow rows in canonical slot order.
    #[must_use]
    pub fn flows(&self) -> &[SelectedNativeFlow<'a>] {
        &self.flows
    }
}

/// Unchanged Rust Realized BFG and selected original-source native control evidence.
pub struct ComposedBehavioralEvents<'a> {
    native: SelectedNativeProgram<'a>,
    rust: RealizedBehavioralFlowGraph,
    events: Vec<crate::behavioral_realization::NativeControlEventObservation>,
}

impl<'a> ComposedBehavioralEvents<'a> {
    /// Returns the original source and callable identities for every native lane.
    #[must_use]
    pub const fn native(&self) -> &SelectedNativeProgram<'a> {
        &self.native
    }

    /// Returns the ordinary Rust Realized BFG compiled under the original authority.
    #[must_use]
    pub const fn rust(&self) -> &RealizedBehavioralFlowGraph {
        &self.rust
    }

    /// Returns native structural control observations in canonical slot order.
    #[must_use]
    pub fn events(&self) -> &[crate::behavioral_realization::NativeControlEventObservation] {
        &self.events
    }
}

/// One read-only capture shared by explicitly configured native producers.
///
/// Each producer operates on the same retained original bytes with its own
/// context. Use `select` to revalidate the current repository before publication.
pub struct NativeProgramCapture<'root> {
    source: NativeSource<'root>,
}

impl<'root> NativeProgramCapture<'root> {
    /// Captures complete original source and independently resolves ownership.
    ///
    /// # Errors
    /// Refuses unavailable, unsafe, incomplete or changing original source and authority.
    pub fn capture(root: &'root Path) -> Result<Self, AuditError> {
        NativeSource::capture_for_dependencies(root, "Selected native program")
            .map(|source| Self { source })
            .map_err(native_program_capture_error)
    }

    /// Captures one original snapshot for scoped native and ordinary Rust composition.
    ///
    /// # Errors
    /// Refuses unavailable, unsafe, incomplete or changing original source and authority.
    pub fn capture_for_composition(root: &'root Path) -> Result<Self, AuditError> {
        NativeSource::capture_with(
            root,
            "Program Semantics composition",
            NativeAuthorityScope::ProgramComposition,
        )
        .map(|source| Self { source })
        .map_err(native_program_capture_error)
    }

    /// Captures original source, Rust analysis inputs and exact declared effect policy.
    ///
    /// # Errors
    /// Refuses unsafe, incomplete, ambiguous or changing original repository input.
    pub fn capture_for_environment_effects(root: &'root Path) -> Result<Self, AuditError> {
        NativeSource::capture_with(
            root,
            "Native environment composition",
            NativeAuthorityScope::EnvironmentComposition,
        )
        .map(|source| Self { source })
        .map_err(native_program_capture_error)
    }

    /// Captures the original source, ownership and authored return contracts.
    ///
    /// # Errors
    /// Refuses unavailable, unsafe, incomplete or changing original authority.
    pub fn capture_for_authored_returns(root: &'root Path) -> Result<Self, AuditError> {
        NativeSource::capture_with(
            root,
            "Native program return assessment",
            NativeAuthorityScope::AuthoredReturn,
        )
        .map(|source| Self { source })
        .map_err(native_program_capture_error)
    }

    /// Returns the repository selected by this capture.
    #[must_use]
    pub const fn root(&self) -> &'root Path {
        self.source.root()
    }

    /// Produces one selected Go link over the immutable captured source.
    ///
    /// # Errors
    /// Refuses an invalid worker response, context or selected subject.
    pub fn observe_go(
        &self,
        selected: crate::go_observation::GoCallableSelection<'_>,
        context: crate::go_observation::GoBuildContext,
        host: crate::go_observation::GoCallableHost<'_>,
        launch_module: impl FnOnce(&[u8]) -> Result<Vec<u8>, crate::go_observation::GoObservationError>,
        launch_body: impl FnOnce(&[u8]) -> Result<Vec<u8>, crate::go_observation::GoObservationError>,
    ) -> Result<NativeCallableOutcome, crate::go_observation::GoObservationError> {
        crate::go_observation::linked_callable_from_capture(
            &self.source,
            selected,
            context,
            host,
            launch_module,
            launch_body,
        )
    }

    /// Produces one selected Go link under the explicitly admitted abrupt-control edition.
    ///
    /// # Errors
    /// Refuses an incompatible exchange, context or original source selection.
    pub fn observe_go_abrupt_control(
        &self,
        selected: crate::go_observation::GoCallableSelection<'_>,
        context: crate::go_observation::GoBuildContext,
        host: crate::go_observation::GoCallableHost<'_>,
        launch_module: impl FnOnce(&[u8]) -> Result<Vec<u8>, crate::go_observation::GoObservationError>,
        launch_body: impl FnOnce(&[u8]) -> Result<Vec<u8>, crate::go_observation::GoObservationError>,
    ) -> Result<NativeCallableOutcome, crate::go_observation::GoObservationError> {
        crate::go_observation::abrupt_control_from_capture(
            &self.source,
            selected,
            context,
            host,
            launch_module,
            launch_body,
        )
    }

    /// Produces one selected Python lexical link over the immutable captured source.
    ///
    /// # Errors
    /// Refuses an invalid worker response, context or selected subject.
    pub fn observe_python(
        &self,
        selected: crate::python_observation::PythonCallableSelection<'_>,
        scope: &crate::python_observation::PythonImportScope,
        producer: &crate::python_observation::PythonScalarProducer,
        exchange: impl FnOnce(
            Vec<u8>,
        )
            -> Result<Vec<u8>, crate::python_observation::PythonObservationError>,
    ) -> Result<NativeCallableOutcome, crate::python_observation::PythonObservationError> {
        crate::python_observation::linked_callable_from_capture(
            &self.source,
            selected,
            scope,
            producer,
            exchange,
        )
    }

    /// Links a Python lexical body under independently selected ordered Boolean inputs.
    ///
    /// This mode is for explicit finite analysis. It does not establish a Python
    /// calling convention or the types of actual project inputs.
    ///
    /// # Errors
    /// Refuses incompatible inputs, source scope or mismatched trusted worker evidence.
    pub fn observe_python_parameter_model(
        &self,
        selected: crate::python_observation::PythonCallableSelection<'_>,
        scope: &crate::python_observation::PythonImportScope,
        producer: &crate::python_observation::PythonScalarProducer,
        parameters: &[String],
        exchange: impl FnOnce(
            Vec<u8>,
        )
            -> Result<Vec<u8>, crate::python_observation::PythonObservationError>,
    ) -> Result<NativeCallableOutcome, crate::python_observation::PythonObservationError> {
        crate::python_observation::parameter_model_from_capture(
            &self.source,
            selected,
            scope,
            producer,
            parameters,
            exchange,
        )
    }

    /// Produces one selected Python link under the semantic abrupt-control edition.
    ///
    /// # Errors
    /// Refuses an incompatible exchange, context or original source selection.
    pub fn observe_python_abrupt_control(
        &self,
        selected: crate::python_observation::PythonCallableSelection<'_>,
        scope: &crate::python_observation::PythonImportScope,
        producer: &crate::python_observation::PythonScalarProducer,
        parameters: &[String],
        exchange: impl FnOnce(
            Vec<u8>,
        )
            -> Result<Vec<u8>, crate::python_observation::PythonObservationError>,
    ) -> Result<NativeCallableOutcome, crate::python_observation::PythonObservationError> {
        crate::python_observation::abrupt_control_from_capture(
            &self.source,
            selected,
            scope,
            producer,
            parameters,
            exchange,
        )
    }

    /// Observes a finite Go callable closure over this immutable source.
    ///
    /// # Errors
    /// Refuses invalid or mismatched module, body or producer transport.
    pub fn observe_go_calls(
        &self,
        selected: crate::go_observation::GoCallableSelection<'_>,
        context: crate::go_observation::GoBuildContext,
        host: crate::go_observation::GoCallableHost<'_>,
        launch_module: impl FnOnce(&[u8]) -> Result<Vec<u8>, crate::go_observation::GoObservationError>,
        launch_body: impl FnOnce(&[u8]) -> Result<Vec<u8>, crate::go_observation::GoObservationError>,
    ) -> Result<NativeCallObservation, crate::go_observation::GoObservationError> {
        crate::go_observation::calls_from_capture(
            &self.source,
            selected,
            context,
            host,
            launch_module,
            launch_body,
        )
    }

    /// Observes a finite lexical Python callable closure over this immutable source.
    ///
    /// # Errors
    /// Refuses invalid source scope or mismatched trusted producer transport.
    pub fn observe_python_calls(
        &self,
        selected: crate::python_observation::PythonCallableSelection<'_>,
        scope: &crate::python_observation::PythonImportScope,
        producer: &crate::python_observation::PythonScalarProducer,
        exchange: impl FnOnce(
            Vec<u8>,
        )
            -> Result<Vec<u8>, crate::python_observation::PythonObservationError>,
    ) -> Result<NativeCallObservation, crate::python_observation::PythonObservationError> {
        crate::python_observation::calls_from_capture(
            &self.source,
            selected,
            scope,
            producer,
            exchange,
        )
    }

    /// Observes direct standard Go environment-read sites and original Module policy.
    ///
    /// # Errors
    /// Refuses incompatible capture selection, exact source or trusted Go context.
    pub fn observe_go_environment(
        &self,
        source_path: &str,
        selection: crate::go_observation::GoPackageSelection<'_>,
        host: crate::go_observation::GoFilesystemHost<'_>,
        launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, crate::go_observation::GoObservationError>,
    ) -> Result<CapturedNativeEnvironmentObservation, crate::go_observation::GoObservationError>
    {
        let (original, ownership) = self
            .environment_original()
            .ok_or(crate::go_observation::GoObservationError::UnsupportedContext)?;
        let owner = native_effect_policy(original, ownership, source_path);
        let receipt = crate::go_observation::go_environment_policy_in_capture(
            &self.source,
            owner.as_ref(),
            source_path,
            selection,
            host,
            launch,
        )?;
        Ok(CapturedNativeEnvironmentObservation {
            source_path: source_path.into(),
            source_view_ref: self.source.view.digest().into(),
            projection: NativeEnvironmentProjection::Go(Box::new(receipt)),
        })
    }

    /// Observes the closed conditional Python environment lookup and original Module policy.
    ///
    /// # Errors
    /// Refuses incompatible capture selection, source scope or trusted Python context.
    pub fn observe_python_environment(
        &self,
        subject: &crate::python_observation::PythonScalarSubject,
        scope: &crate::python_observation::PythonImportScope,
        host: crate::python_observation::PythonSourceCallHost<'_>,
        compile: impl FnOnce(
            &[u8],
            &[u8],
        )
            -> Result<Vec<u8>, crate::python_observation::PythonObservationError>,
        origin: impl FnOnce() -> Result<Vec<u8>, crate::python_observation::PythonObservationError>,
    ) -> Result<
        CapturedNativeEnvironmentObservation,
        crate::python_observation::PythonObservationError,
    > {
        let (original, ownership) = self
            .environment_original()
            .ok_or(crate::python_observation::PythonObservationError::HostUnavailable)?;
        let owner = native_effect_policy(original, ownership, &subject.source_path);
        let receipt = crate::python_observation::python_environment_policy_in_capture(
            &self.source,
            owner.as_ref(),
            subject,
            scope,
            host,
            compile,
            origin,
        )?;
        Ok(CapturedNativeEnvironmentObservation {
            source_path: subject.source_path.clone(),
            source_view_ref: self.source.view.digest().into(),
            projection: NativeEnvironmentProjection::Python(Box::new(receipt)),
        })
    }

    /// Composes selected effect receipts under one capture and revalidates original source.
    ///
    /// # Errors
    /// Refuses invalid size, duplicate paths, stale evidence, and incomplete original input.
    pub fn compose_environment_effects<'a>(
        &self,
        observations: &[&'a CapturedNativeEnvironmentObservation],
    ) -> Result<ComposedEnvironmentAnalysis<'a>, AuditError> {
        if observations.is_empty() || observations.len() > SelectedNativeProgram::MAX_CALLABLES {
            return Err(AuditError::InputMismatch(
                "native environment composition must contain 1 to 64 observations".into(),
            ));
        }
        let (original, _) = self.environment_original().ok_or_else(|| {
            AuditError::InputMismatch(
                "native environment effects were not selected by this capture".into(),
            )
        })?;
        let mut ordered = BTreeMap::new();
        for &member in observations {
            let key = member.evaluation_key();
            if member.source_view_ref != self.source.view.digest()
                || key.source_manifest_digest() != self.source.binding.source_manifest_digest
                || key.authority_binding_digest() != self.source.binding.authority_digest
            {
                return Err(AuditError::InputMismatch(
                    "native environment effect evidence is outside the exact original input".into(),
                ));
            }
            if ordered
                .insert(member.source_path.as_str(), member)
                .is_some()
            {
                return Err(AuditError::InputMismatch(
                    "native environment composition contains a duplicate source path".into(),
                ));
            }
        }
        let rust = compile_observation_state_effect(original)?;
        self.source
            .revalidate()
            .map_err(native_program_capture_error)?;
        Ok(ComposedEnvironmentAnalysis {
            source_view_ref: self.source.view.digest().into(),
            source_manifest_digest: self.source.binding.source_manifest_digest.clone(),
            authority_binding_digest: self.source.binding.authority_digest.clone(),
            rust,
            observations: ordered.into_values().collect(),
        })
    }

    fn environment_original(&self) -> Option<(&PreparedAnalysis, &SourceOwnershipResolution)> {
        if !self.source.binding.environment_composition {
            return None;
        }
        self.source
            .binding
            .composition
            .as_deref()
            .zip(self.source.binding.dependency_ownership.as_ref())
    }

    /// Binds the retained links and revalidates the exact current repository.
    ///
    /// # Errors
    /// Refuses missing, excessive, duplicate, stale, or incompatible observations.
    pub fn select<'a>(
        &self,
        selected: &[&'a LinkedNativeCallable],
    ) -> Result<SelectedNativeProgram<'a>, AuditError> {
        check_native_program_population(selected)?;
        let program = select_captured_native_program(&self.source, selected)?;
        self.source
            .revalidate()
            .map_err(native_program_capture_error)?;
        Ok(program)
    }

    /// Assembles ordinary Rust and selected native facts over one stabilized source.
    ///
    /// # Errors
    /// Refuses captures unprepared for composition, incompatible links, invalid
    /// Rust input and original source or authority drift.
    pub fn compose<'a>(
        &self,
        selected: &[&'a LinkedNativeCallable],
    ) -> Result<ComposedProgramSemanticModel<'a>, AuditError> {
        let (_, program) = self.assemble(selected)?;
        self.source
            .revalidate()
            .map_err(native_program_capture_error)?;
        Ok(program)
    }

    /// Analyzes ordinary Rust and selected native bodies under the same original capture.
    ///
    /// The native result carries static upper bounds or unresolved outcomes. The
    /// original Rust evaluator and selected function contracts remain unchanged.
    ///
    /// # Errors
    /// Refuses invalid composition inputs, Rust semantic analysis, contract errors,
    /// or changes to the original source and authority before publication.
    pub fn analyze_composed_domains<'a>(
        &self,
        selected: &[&'a LinkedNativeCallable],
    ) -> Result<ComposedProgramDomainAnalysis<'a>, AuditError> {
        let (original, program) = self.assemble(selected)?;
        let (_, rust) = analyze_prepared_domains(original, program.rust_program())?;
        let analysis = ComposedProgramDomainAnalysis::new(program, rust);
        self.source
            .revalidate()
            .map_err(native_program_capture_error)?;
        Ok(analysis)
    }

    /// Assembles original Rust information flow and selected native source-site observations.
    ///
    /// The native transfer and returned-value lanes preserve their separate coverage.
    /// These results do not establish cross-language propagation or a native sink classification.
    ///
    /// # Errors
    /// Refuses invalid native selections, absent or invalid Rust governance, and source drift.
    pub fn compose_information_flow<'a>(
        &self,
        selected: &[&'a LinkedNativeCallable],
    ) -> Result<ComposedInformationFlow<'a>, AuditError> {
        check_native_program_population(selected)?;
        let original = self.source.binding.composition.as_deref().ok_or_else(|| {
            AuditError::InputMismatch("program composition was not selected by this capture".into())
        })?;
        let native = select_captured_native_program(&self.source, selected)?;
        let prepared = prepare_audit_from_analysis(self.root(), original.clone())?;
        let models = compile_prepared_information_flow(&prepared)?;
        let flows = native
            .callables()
            .map(|link| SelectedNativeFlow {
                slot_ref: link.slot_ref(),
                source_site_flow: crate::information_flow::observe_lowered_native_scalar_flow(
                    link.body(),
                ),
                returned_value_sensitivity:
                    crate::semantic_analysis::inspect_native_boolean_sensitivity(link.body()),
            })
            .collect();
        self.source
            .revalidate()
            .map_err(native_program_capture_error)?;
        Ok(ComposedInformationFlow {
            program: ComposedProgramSemanticModel::from_snapshot(models.psm, native),
            rust: models.information_flow,
            flows,
        })
    }

    /// Composes governed Rust realization and selected native structural control evidence.
    ///
    /// Native observations carry no checkpoint fulfillment, bypass or execution claim.
    ///
    /// # Errors
    /// Refuses invalid source selection, unavailable original governance, and source drift.
    pub fn compose_behavioral_events<'a>(
        &self,
        selected: &[&'a LinkedNativeCallable],
    ) -> Result<ComposedBehavioralEvents<'a>, AuditError> {
        self.compose_native_behavioral_events(selected, false)
    }

    /// Composes native abrupt control with exact closed and local guard proofs.
    ///
    /// The ordinary Rust result and original authority remain independently bound.
    ///
    /// # Errors
    /// Refuses invalid source selection, unavailable governance, and source drift.
    pub fn compose_abrupt_behavioral_events<'a>(
        &self,
        selected: &[&'a LinkedNativeCallable],
    ) -> Result<ComposedBehavioralEvents<'a>, AuditError> {
        self.compose_native_behavioral_events(selected, true)
    }

    /// Prepares selected original-source native control evidence for immutable inspection.
    ///
    /// # Errors
    /// Refuses incompatible links, unstable source, or excessive retained results.
    pub fn prepare_native_control_query(
        &self,
        selected: &[&LinkedNativeCallable],
    ) -> Result<crate::query::NativeControlQuery, AuditError> {
        check_native_program_population(selected)?;
        let native = select_captured_native_program(&self.source, selected)?;
        let events = native_control_events(&native, true);
        let source = certification_source_digest(&self.source.view);
        let query = crate::query::NativeControlQuery::prepare(source, &native, &events)
            .map_err(|error| AuditError::InputMismatch(error.to_string().into()))?;
        self.source
            .revalidate()
            .map_err(native_program_capture_error)?;
        Ok(query)
    }

    fn compose_native_behavioral_events<'a>(
        &self,
        selected: &[&'a LinkedNativeCallable],
        observe_guard_values: bool,
    ) -> Result<ComposedBehavioralEvents<'a>, AuditError> {
        check_native_program_population(selected)?;
        let original = self.source.binding.composition.as_deref().ok_or_else(|| {
            AuditError::InputMismatch("program composition was not selected by this capture".into())
        })?;
        let native = select_captured_native_program(&self.source, selected)?;
        let prepared = prepare_audit_from_analysis(self.root(), original.clone())?;
        let rust = compile_prepared_realized_bfg(&prepared)?;
        let events = native_control_events(&native, observe_guard_values);
        self.source
            .revalidate()
            .map_err(native_program_capture_error)?;
        Ok(ComposedBehavioralEvents {
            native,
            rust,
            events,
        })
    }

    /// Composes the exact finite local call evidence with one original program.
    ///
    /// # Errors
    /// Refuses unavailable roots, duplicate slots, incompatible source or
    /// authority and changes to the original physical input.
    pub fn compose_native_calls<'a>(
        &self,
        observations: &[&'a NativeCallObservation],
    ) -> Result<ComposedNativeCallAnalysis<'a>, AuditError> {
        if observations.is_empty() || observations.len() > SelectedNativeProgram::MAX_CALLABLES {
            return Err(AuditError::InputMismatch(
                "native call selection must contain 1 to 64 callables".into(),
            ));
        }
        let mut links = Vec::with_capacity(observations.len());
        let mut calls = BTreeMap::new();
        for &observation in observations {
            let link = observation.established_root().ok_or_else(|| {
                AuditError::InputMismatch(
                    "native call closure lacks its exact admitted root".into(),
                )
            })?;
            links.push(link);
            calls.insert(link.slot_ref(), observation);
        }
        let (_, program) = self.assemble(&links)?;
        self.source
            .revalidate()
            .map_err(native_program_capture_error)?;
        Ok(ComposedNativeCallAnalysis::new(program, calls))
    }

    fn assemble<'a>(
        &self,
        selected: &[&'a LinkedNativeCallable],
    ) -> Result<(&PreparedAnalysis, ComposedProgramSemanticModel<'a>), AuditError> {
        check_native_program_population(selected)?;
        let original = self.source.binding.composition.as_deref().ok_or_else(|| {
            AuditError::InputMismatch("program composition was not selected by this capture".into())
        })?;
        let native = select_captured_native_program(&self.source, selected)?;
        let rust = compile_prepared_rust_program(original)?;
        Ok((
            original,
            ComposedProgramSemanticModel::from_snapshot(rust, native),
        ))
    }

    /// Compares selected admitted bodies with the original authored return requirements.
    ///
    /// # Errors
    /// Refuses captures that did not select authored returns, invalid selections,
    /// and source or authority drift before publishing the assessment.
    pub fn assess_authored_returns<'a>(
        &self,
        selected: &[&'a LinkedNativeCallable],
    ) -> Result<SelectedNativeReturnAssessment<'a>, AuditError> {
        self.assess_original_native_returns(selected, false)
    }

    /// Compares selected returns and retains all bounded original authored requirements.
    ///
    /// An empty discovered inventory is valid only with original declared authority.
    ///
    /// # Errors
    /// Refuses incompatible links, an incompatible capture, or original source drift.
    pub fn assess_authored_returns_with_coverage<'a>(
        &self,
        selected: &[&'a LinkedNativeCallable],
    ) -> Result<SelectedNativeReturnAssessment<'a>, AuditError> {
        self.assess_original_native_returns(selected, true)
    }

    fn assess_original_native_returns<'a>(
        &self,
        selected: &[&'a LinkedNativeCallable],
        include_requirement_coverage: bool,
    ) -> Result<SelectedNativeReturnAssessment<'a>, AuditError> {
        check_native_program_population(selected)?;
        let contracts = self
            .source
            .binding
            .native_return_contracts
            .as_deref()
            .ok_or_else(|| {
                AuditError::InputMismatch(
                    "native return contracts were not selected by this capture".into(),
                )
            })?;
        let program = select_captured_native_program(&self.source, selected)?;
        let assessment = assess_selected_returns(
            &self.source,
            contracts,
            program,
            include_requirement_coverage,
        );
        self.source
            .revalidate()
            .map_err(native_program_capture_error)?;
        Ok(assessment)
    }
}

fn check_native_program_population(selected: &[&LinkedNativeCallable]) -> Result<(), AuditError> {
    if selected.is_empty() || selected.len() > SelectedNativeProgram::MAX_CALLABLES {
        return Err(AuditError::InputMismatch(
            "native program selection must contain 1 to 64 callables".into(),
        ));
    }
    Ok(())
}

fn native_control_events(
    native: &SelectedNativeProgram<'_>,
    observe_guard_values: bool,
) -> Vec<crate::behavioral_realization::NativeControlEventObservation> {
    native
        .callables()
        .map(|callable| {
            crate::behavioral_realization::observe_native_control_events(
                callable,
                observe_guard_values,
            )
        })
        .collect()
}

fn select_captured_native_program<'a>(
    source: &NativeSource<'_>,
    selected: &[&'a LinkedNativeCallable],
) -> Result<SelectedNativeProgram<'a>, AuditError> {
    if selected
        .iter()
        .any(|subject| !source.matches_callable(subject))
    {
        return Err(AuditError::InputMismatch(
            "native callable does not match the exact original program source and authority".into(),
        ));
    }
    SelectedNativeProgram::from_observations(
        source.view.digest().into(),
        source.binding.source_manifest_digest.clone(),
        source.binding.authority_digest.clone(),
        selected,
    )
    .ok_or_else(|| {
        AuditError::InputMismatch(
            "native program selection contains a duplicate declaration slot".into(),
        )
    })
}

fn native_program_capture_error(error: NativeSourceError) -> AuditError {
    AuditError::InputMismatch(match error {
        NativeSourceError::Unavailable(detail) => detail.into(),
        NativeSourceError::Changed => {
            "original native program source changed during selection".into()
        }
    })
}

/// One explicit actual-state native receipt and the exact artifact it may enrich.
#[derive(Clone, Copy)]
pub struct NativeSourceArtifactInput<'a> {
    /// Canonical repository-relative source path selected by the trusted caller.
    pub path: &'a str,
    /// Typed observation previously admitted from an independently selected producer.
    pub receipt: NativeRegionInput<'a>,
}

/// Composes selected actual-state native facts through the ordinary Source Artifact producer.
///
/// The caller chooses exact process-local receipts. Their source view, admitted
/// file bytes and original authority must match one independently captured
/// snapshot. Ownership, profile selection, responsibilities and verification
/// stay with their existing producers. The selected file must have existing Source Artifact membership.
/// The result is an observation without
/// execution, source mutation, cached certification, or manufactured coverage.
///
/// # Errors
/// Refuses invalid authority, stale source, missing or duplicate subjects,
/// incompatible receipts, unsupported paths and excessive observation input.
pub fn compile_repository_source_artifact_model_with_native(
    root: &Path,
    selected: &[NativeSourceArtifactInput<'_>],
) -> Result<SourceArtifactModel, NativeRegionError> {
    compile_repository_source_artifact_model_with_inputs(root, selected, &[])
}

/// Generator attribution explicitly supplied by a trusted host. The host
/// establishes the pairing. Fortress checks the output against captured bytes.
pub struct GeneratedArtifactInput<'a> {
    /// Exact repository-relative output path.
    path: &'a str,
    /// SHA-256 identity of the selected generator artifact.
    generator_digest: String,
    /// SHA-256 identity of its independently supplied generated output.
    output_digest: String,
}

impl<'a> GeneratedArtifactInput<'a> {
    /// Binds a trusted generator and its independently captured output to a path.
    ///
    /// # Errors
    /// Rejects empty generator artifacts and non-portable output paths.
    pub fn from_output(
        path: &'a str,
        generator: &[u8],
        output: &[u8],
    ) -> Result<Self, NativeRegionError> {
        if generator.is_empty() || !crate::filing::is_portable_repository_path(path) {
            return Err(NativeRegionError::SourceUnavailable(
                "invalid generated source selection".into(),
            ));
        }
        Ok(Self {
            path,
            generator_digest: crate::affected_analysis::sha256(generator),
            output_digest: crate::affected_analysis::sha256(output),
        })
    }
}

/// Joins caller-selected generator records and native observations in one actual
/// snapshot. This does not run the generator or authorize any contract.
///
/// # Errors
/// Rejects unmatched output, invalid generator identities, missing ownership
/// and any source or original-authority mismatch in native observations.
pub fn compile_repository_source_artifact_model_with_inputs(
    root: &Path,
    selected: &[NativeSourceArtifactInput<'_>],
    generated: &[GeneratedArtifactInput<'_>],
) -> Result<SourceArtifactModel, NativeRegionError> {
    if selected.len().saturating_add(generated.len()) > 64 {
        return Err(NativeRegionError::SourceUnavailable(
            "native source model exceeds the selected artifact limit".into(),
        ));
    }
    let directory = DirectoryIdentity::capture(root)
        .map_err(|error| NativeRegionError::SourceUnavailable(error.to_string()))?;
    let view = observe_native_source(root)?;
    let prepared = prepare_analysis_from_view(view.clone())?;
    validate_native_observation_authority(&prepared, "native source model")?;
    let authority = prepared_authority_binding(&prepared)?.digest();
    let binding = NativeRegionContext {
        actual: true,
        view: &view,
        manifest_ref: prepared.source_manifest.entries_digest(),
        authority_ref: &authority,
    };
    let mut native = selected_native_source_observations(&binding, selected)?;
    native.bind_generated(&prepared.observed_files, generated)?;
    let result = compile_analysis_source_architecture(&prepared, None, &native)?;
    if !all_artifacts_present(
        result.model(),
        selected
            .iter()
            .map(|entry| entry.path)
            .chain(generated.iter().map(|entry| entry.path)),
    ) {
        return Err(NativeRegionError::ArtifactMembershipUnavailable);
    }
    revalidate_native_source(root, &directory, &view)?;
    Ok(result.model().clone())
}

fn all_artifacts_present<'a>(
    model: &SourceArtifactModel,
    mut paths: impl Iterator<Item = &'a str>,
) -> bool {
    paths.all(|path| {
        model
            .artifacts()
            .iter()
            .any(|artifact| artifact.path() == path)
    })
}

#[derive(Default)]
struct NativeArtifactProjection {
    command_binding: Option<String>,
    command_domains: Option<crate::program_semantics::native_graph::NativePointerObservations>,
    generated: Vec<GeneratedSource>,
    observations: Vec<SourceObservation>,
    archetypes: Vec<SourceArchetypeObservation>,
    facts: BTreeMap<String, Vec<SourceProfileFact>>,
    adapters_by_path: BTreeMap<String, BTreeSet<String>>,
}

impl NativeArtifactProjection {
    fn bind_generated(
        &mut self,
        files: &SourceView,
        generated: &[GeneratedArtifactInput<'_>],
    ) -> Result<(), AuditError> {
        if generated.len() > 64 {
            return Err(AuditError::InputMismatch(
                "generated source selection exceeds limit".into(),
            ));
        }
        for record in generated {
            if files
                .get(record.path)
                .is_none_or(|bytes| crate::affected_analysis::sha256(bytes) != record.output_digest)
            {
                return Err(AuditError::InputMismatch(
                    format!("generated source identity mismatch for {}", record.path).into(),
                ));
            }
            self.generated.push(GeneratedSource::new(
                record.path,
                Some(format!("host-selected:{}", record.generator_digest)),
            ));
        }
        Ok(())
    }
}

fn selected_native_source_observations(
    binding: &NativeRegionContext<'_>,
    selected: &[NativeSourceArtifactInput<'_>],
) -> Result<NativeArtifactProjection, NativeRegionError> {
    selected_native_source_observations_with_tests(binding, selected, &[])
}

fn selected_native_source_observations_with_tests(
    binding: &NativeRegionContext<'_>,
    selected: &[NativeSourceArtifactInput<'_>],
    tests: &[GoSelectedTestInventory],
) -> Result<NativeArtifactProjection, NativeRegionError> {
    let mut unique = BTreeSet::new();
    let mut native = NativeArtifactProjection::default();
    let production = selected.iter().map(|entry| {
        (
            entry.path,
            binding.profile_observations(entry.path, entry.receipt),
        )
    });
    let profiles = tests
        .iter()
        .flat_map(|inventory| &inventory.profiles)
        .map(|profile| (profile.path.as_str(), binding.test_profile(profile)));
    for (path, projection) in production.chain(profiles) {
        if !unique.insert(path) {
            return Err(NativeRegionError::DuplicateSubject);
        }
        let projection = projection?;
        if native
            .observations
            .len()
            .saturating_add(projection.observations.len())
            > 32_768
        {
            return Err(NativeRegionError::SourceUnavailable(
                "native source model exceeds the observation limit".into(),
            ));
        }
        native.observations.extend(projection.observations);
        if let Some(archetype) = projection.archetype {
            native.archetypes.push(archetype);
            native
                .adapters_by_path
                .entry(path.to_owned())
                .or_default()
                .insert(GO_SOURCE_PROFILE_ADAPTER.to_owned());
            native.facts.insert(path.to_owned(), projection.facts);
        }
    }
    for entry in selected {
        if let NativeRegionInput::GoWorkspace(receipt) = entry.receipt
            && receipt.generated_source(entry.path)
        {
            // A compiler marker cannot authenticate a generator. Preserve
            // the shared missing-provenance conclusion until independently bound.
            native
                .generated
                .push(GeneratedSource::new(entry.path, None));
        }
    }
    Ok(native)
}

impl From<AuditError> for NativeRegionError {
    fn from(error: AuditError) -> Self {
        Self::SourceUnavailable(error.to_string())
    }
}

/// Deterministic inspection of authored Modules and resolved implementation ownership.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ModuleInspection {
    schema_version: u16,
    project_authority: ProjectGovernanceState,
    #[serde(skip_serializing_if = "Option::is_none")]
    governance_detail: Option<String>,
    modules: Vec<InspectedModule>,
    analysis_territories: Vec<InspectedAnalysisTerritory>,
    ownership_diagnostics: Vec<SourceOwnershipDiagnostic>,
}

impl ModuleInspection {
    /// Serializes canonical UTF-8 JSON with two-space indentation and one LF.
    ///
    /// # Errors
    ///
    /// Returns a serialization error if the model cannot be represented.
    pub fn to_canonical_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self).map(|mut value| {
            value.push('\n');
            value
        })
    }

    /// Returns declared semantic Modules.
    #[must_use]
    pub fn modules(&self) -> &[InspectedModule] {
        &self.modules
    }

    /// Returns mechanically observed ownership territories for unmapped source.
    #[must_use]
    pub fn analysis_territories(&self) -> &[InspectedAnalysisTerritory] {
        &self.analysis_territories
    }

    /// Returns authored-binding problems that did not blind observation.
    #[must_use]
    pub fn ownership_diagnostics(&self) -> &[SourceOwnershipDiagnostic] {
        &self.ownership_diagnostics
    }

    /// Returns the human-readable project-authority state.
    #[must_use]
    pub const fn project_authority_state(&self) -> &'static str {
        match self.project_authority {
            ProjectGovernanceState::Declared => "DECLARED",
            ProjectGovernanceState::Absent => "MISSING",
            ProjectGovernanceState::Invalid => "INVALID",
        }
    }

    /// Returns the canonical project-authority diagnostic when one exists.
    #[must_use]
    pub fn governance_detail(&self) -> Option<&str> {
        self.governance_detail.as_deref()
    }

    /// Returns whether Module conclusions are backed by valid authored authority.
    #[must_use]
    pub fn has_declared_authority(&self) -> bool {
        self.project_authority == ProjectGovernanceState::Declared
    }

    /// Returns whether authored governance and resolved ownership are valid.
    ///
    /// Missing project authority remains a valid observation-only state. An
    /// invalid declaration or ambiguous binding is not.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.project_authority != ProjectGovernanceState::Invalid
            && self.ownership_diagnostics.is_empty()
    }
}

/// One declared Module and its current source-placement projection.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct InspectedModule {
    module: String,
    contract: String,
    authority: String,
    parent: Option<String>,
    bindings: Vec<crate::project::SourcePathBinding>,
    observed_sources: usize,
}

impl InspectedModule {
    /// Returns the stable Module identity.
    #[must_use]
    pub fn module(&self) -> &str {
        &self.module
    }

    /// Returns the authoritative contract location.
    #[must_use]
    pub fn contract(&self) -> &str {
        &self.contract
    }

    /// Returns physical-containment or logical-binding authority.
    #[must_use]
    pub fn authority(&self) -> &str {
        &self.authority
    }

    /// Returns authored binding count.
    #[must_use]
    pub fn bindings(&self) -> &[crate::project::SourcePathBinding] {
        &self.bindings
    }

    /// Returns currently observed source count.
    #[must_use]
    pub const fn observed_sources(&self) -> usize {
        self.observed_sources
    }
}

/// One Cargo-derived analysis owner retained for architecturally unmapped source.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct InspectedAnalysisTerritory {
    territory: String,
    path: String,
    observed_sources: usize,
}

impl InspectedAnalysisTerritory {
    /// Returns the deterministic analysis-only identity.
    #[must_use]
    pub fn territory(&self) -> &str {
        &self.territory
    }

    /// Returns the repository-relative Cargo territory path.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Returns currently observed source count.
    #[must_use]
    pub const fn observed_sources(&self) -> usize {
        self.observed_sources
    }
}

/// Inspects declared and analysis-only source ownership without evaluating PFS conformance.
///
/// # Errors
///
/// Returns [`AuditError`] when stable repository observation itself fails.
pub fn inspect_repository_modules(root: impl AsRef<Path>) -> Result<ModuleInspection, AuditError> {
    let prepared = prepare_analysis(root.as_ref())?;
    let project_authority =
        if prepared.project_state == ProjectGovernanceState::Declared && prepared.ccg().is_none() {
            ProjectGovernanceState::Invalid
        } else {
            prepared.project_state
        };
    let governance_detail = if project_authority == ProjectGovernanceState::Invalid
        && prepared.project_state == ProjectGovernanceState::Declared
    {
        Some(prepared.ccg_compilation.violations().first().map_or_else(
            || "Module Contract authority could not be resolved".into(),
            ToString::to_string,
        ))
    } else {
        prepared.project_detail.clone()
    };
    let logical = prepared
        .project_configuration
        .as_ref()
        .map(|project| {
            project
                .logical_modules()
                .iter()
                .map(|module| (module.module(), module))
                .collect::<BTreeMap<_, _>>()
        })
        .unwrap_or_default();
    let mut modules = prepared
        .ccg()
        .into_iter()
        .flat_map(ContractCoherencyGraph::modules)
        .map(|(id, module)| {
            let declaration = logical.get(id.as_str()).copied();
            InspectedModule {
                module: id.clone(),
                contract: module.contract_path().into(),
                authority: if declaration.is_some() {
                    "LOGICAL_PATH_BINDING"
                } else {
                    "PHYSICAL_CONTAINMENT"
                }
                .into(),
                parent: module.parent_id().map(str::to_owned),
                bindings: declaration.map_or_else(Vec::new, |value| value.bindings().to_vec()),
                observed_sources: prepared
                    .ownerships
                    .iter()
                    .chain(&prepared.native_source_ownerships)
                    .filter(|ownership| ownership.owner() == id)
                    .count(),
            }
        })
        .collect::<Vec<_>>();
    modules.sort_by(|left, right| left.module.cmp(&right.module));
    let mut territories = BTreeMap::<(String, String), usize>::new();
    for ownership in &prepared.ownerships {
        if ownership.authority() == SourceOwnershipAuthority::CargoAnalysisTerritory {
            *territories
                .entry((ownership.owner().into(), ownership.territory_path().into()))
                .or_default() += 1;
        }
    }
    Ok(ModuleInspection {
        schema_version: 1,
        project_authority,
        governance_detail,
        modules,
        analysis_territories: territories
            .into_iter()
            .map(
                |((territory, path), observed_sources)| InspectedAnalysisTerritory {
                    territory,
                    path,
                    observed_sources,
                },
            )
            .collect(),
        ownership_diagnostics: prepared.ownership_diagnostics,
    })
}

/// Projects exact CCG Test-to-Requirement facts into Source Architecture relationships.
///
/// # Errors
/// Refuses a CCG without a source-observed Test inventory.
pub fn source_verification_relationships(
    ccg: &ContractCoherencyGraph,
) -> Result<Vec<SourceVerificationRelationship>, AuditError> {
    let observed = ccg.observed_tests().ok_or_else(|| {
        AuditError::ContractState("CCG lacks source-observed Tests for Source Architecture".into())
    })?;
    Ok(observed
        .iter()
        .filter_map(|test| {
            let requirement_id = test.declared_requirement()?;
            let requirement = ccg.requirements().get(requirement_id)?;
            Some(SourceVerificationRelationship::new(
                test.path(),
                requirement.feature(),
                requirement_id,
                test.id(),
            ))
        })
        .collect())
}

fn compile_source_architecture_from_native(
    prepared: &PreparedAudit,
    ccg: &ContractCoherencyGraph,
    psm: Option<&ProgramSemanticModel>,
    native: &NativeArtifactProjection,
) -> Result<SourceArchitectureEvaluation, AuditError> {
    let responsibilities = owned_code_file_responsibilities(
        &prepared.observed_files,
        ccg,
        &prepared.native_source_ownerships,
    )
    .map_err(|error| AuditError::ContractState(error.into()))?;
    let observation_input = implementation_input(
        &prepared.snapshot,
        &prepared.observed_files,
        &prepared.ownerships,
    )?;
    let verification_relationships = source_verification_relationships(ccg)?;
    compile_source_architecture(
        &SnapshotSourceArchitecture {
            project_id: Some(prepared.snapshot.project_id()),
            project_model_authority: "project-model/project-filing-system-v2",
            files: &prepared.observed_files,
            ownerships: &prepared.ownerships,
            native_source_ownerships: &prepared.native_source_ownerships,
            standard: &prepared.standard,
            native,
        },
        &observation_input,
        &responsibilities,
        &verification_relationships,
        psm,
    )
}

struct SnapshotSourceArchitecture<'a> {
    project_id: Option<&'a str>,
    project_model_authority: &'a str,
    files: &'a BTreeMap<String, Vec<u8>>,
    ownerships: &'a [SourceOwnership],
    native_source_ownerships: &'a [SourceOwnership],
    standard: &'a LoadedStandard,
    native: &'a NativeArtifactProjection,
}

fn compile_source_architecture(
    snapshot: &SnapshotSourceArchitecture<'_>,
    observation_input: &ImplementationObservationInput,
    responsibilities: &[CodeFileResponsibility],
    verification_relationships: &[SourceVerificationRelationship],
    psm: Option<&ProgramSemanticModel>,
) -> Result<SourceArchitectureEvaluation, AuditError> {
    let artifacts = source_artifact_inputs(
        snapshot.ownerships,
        snapshot.native_source_ownerships,
        responsibilities,
    );
    let cargo = observe_cargo_analysis_territories(observation_input)
        .map_err(AuditError::ImplementationObservation)?;
    let rust_profile = observe_rust_source_profile(snapshot.files, &artifacts, &cargo)
        .map_err(|error| AuditError::ContractState(error.to_string().into()))?;
    let mut observations = rust_profile.observations().to_vec();
    let mut languages = vec![
        LanguageAssignment::new("rs", "rust", RUST_SOURCE_LANGUAGE_OBSERVER),
        LanguageAssignment::new("go", "go", NATIVE_SOURCE_EXTENSION_OBSERVER),
        LanguageAssignment::new("py", "python", NATIVE_SOURCE_EXTENSION_OBSERVER),
    ];
    if let Some(psm) = psm {
        languages.extend(
            psm.semantic_inputs()
                .iter()
                .filter(|input| input.role() == ProgramInputRole::RustSource)
                .map(|input| {
                    LanguageAssignment::for_source(
                        input.path(),
                        input.sha256(),
                        "rust",
                        RUST_SOURCE_LANGUAGE_OBSERVER,
                    )
                }),
        );
        observations.extend(observations_from_psm(psm));
    }
    observations.extend_from_slice(&snapshot.native.observations);
    observations.sort();
    observations.dedup();
    let mut archetypes = rust_profile.archetypes().to_vec();
    archetypes.extend_from_slice(&snapshot.native.archetypes);
    archetypes.sort();
    archetypes.dedup();
    let mut profile_facts = rust_profile.facts().clone();
    for (path, facts) in &snapshot.native.facts {
        profile_facts
            .entry(path.clone())
            .or_default()
            .extend(facts.clone());
    }
    let available_adapters = [
        "fortress-core/program-semantics-v4".to_owned(),
        "fortress-core/rust-source-profile-v1".to_owned(),
    ]
    .into_iter()
    .collect();
    let psm_digest = psm
        .map(ProgramSemanticModel::digest)
        .transpose()
        .map_err(|error| AuditError::ContractState(error.to_string().into()))?;
    // Source Architecture binds only the authorities that can alter source
    // structure. Certification independently binds this derived result to the
    // complete exact repository snapshot.
    let source_identity = projection_dependency_digest(
        snapshot.files,
        snapshot.standard,
        ProjectionKind::SourceArtifacts,
    )?;
    evaluate_source_architecture(&SourceArchitectureInput {
        project_id: snapshot.project_id,
        source_identity: &source_identity,
        artifacts: &artifacts,
        project_model_authority: snapshot.project_model_authority,
        files: snapshot.files,
        responsibilities,
        profiles: &SourceProfileRegistry::standard(),
        languages: &languages,
        observations: &observations,
        archetype_observations: &archetypes,
        profile_facts: &profile_facts,
        generated_sources: &snapshot.native.generated,
        verification_relationships,
        available_adapters: &available_adapters,
        available_adapters_by_path: &snapshot.native.adapters_by_path,
        psm_digest: psm_digest.as_deref(),
        standard_edition: snapshot.standard.bundle.edition(),
    })
    .map_err(AuditError::SourceArchitecture)
}

fn program_input_from_observed(
    prepared: &PreparedAudit,
    ccg: &ContractCoherencyGraph,
    observation_input: ImplementationObservationInput,
    observed: &ObservedImplementation,
) -> ProgramSemanticInput {
    let testing_modules = ccg
        .modules()
        .iter()
        .filter(|(_, module)| module.path() == "testing" || module.path().ends_with("/testing"))
        .map(|(id, _)| id.clone());
    let observed_dependencies = observed.module_dependencies().iter().map(|dependency| {
        (
            dependency.source_module().to_owned(),
            dependency.target_module().to_owned(),
        )
    });
    ProgramSemanticInput::new(
        prepared.snapshot.project_id(),
        observation_input,
        testing_modules,
        observed_dependencies,
    )
}

fn analysis_implementation_input(prepared: &PreparedAnalysis) -> ImplementationObservationInput {
    let files = prepared
        .observed_files
        .iter()
        .map(|(path, bytes)| SnapshotBoundFile::from_bytes(path, bytes.clone()))
        .collect();
    ImplementationObservationInput::new_with_ownership(
        &prepared.source_identity,
        files,
        prepared.ownerships.clone(),
    )
}

fn compile_analysis_psm(
    prepared: &PreparedAnalysis,
    observation_input: ImplementationObservationInput,
    observed: &ObservedImplementation,
) -> Result<ProgramSemanticModel, AuditError> {
    let testing_modules = prepared.ccg().into_iter().flat_map(|ccg| {
        ccg.modules()
            .iter()
            .filter(|(_, module)| module.path() == "testing" || module.path().ends_with("/testing"))
            .map(|(id, _)| id.clone())
    });
    let observed_dependencies = observed.module_dependencies().iter().map(|dependency| {
        (
            dependency.source_module().to_owned(),
            dependency.target_module().to_owned(),
        )
    });
    let input = if let Some(project_id) = prepared.project_id() {
        ProgramSemanticInput::new(
            project_id,
            observation_input,
            testing_modules,
            observed_dependencies,
        )
    } else {
        ProgramSemanticInput::observed(observation_input, testing_modules, observed_dependencies)
    };
    compile_program_semantic_model(&input).map_err(AuditError::ProgramSemantics)
}

fn compile_observation_state_effect(
    prepared: &PreparedAnalysis,
) -> Result<StateEffectAnalysisEvaluation, AuditError> {
    let observation_input = analysis_implementation_input(prepared);
    let observed = observe_rust_implementation(&observation_input)
        .map_err(AuditError::ImplementationObservation)?;
    let psm = compile_analysis_psm(prepared, observation_input, &observed)?;
    analyze_observation_state_effect(prepared, &psm)
}

fn analyze_observation_state_effect(
    prepared: &PreparedAnalysis,
    psm: &ProgramSemanticModel,
) -> Result<StateEffectAnalysisEvaluation, AuditError> {
    let (contracts, semantic) = analyze_prepared_domains(prepared, psm)?;
    analyze_prepared_effects(prepared, psm, &contracts, &semantic)
}

fn analyze_prepared_effects(
    prepared: &PreparedAnalysis,
    psm: &ProgramSemanticModel,
    contracts: &ResolvedFunctionContracts,
    semantic: &SemanticAnalysisEvaluation,
) -> Result<StateEffectAnalysisEvaluation, AuditError> {
    let state_sources = prepared
        .ccg()
        .map(|ccg| state_contract_sources(ccg, &prepared.observed_files))
        .transpose()?
        .unwrap_or_default();
    let state_contracts =
        load_state_contracts(psm, state_sources).map_err(AuditError::StateContracts)?;
    let summary_catalog = operation_summary_catalog(&prepared.observed_files)?;
    analyze_state_effects_with_summaries(
        psm,
        semantic,
        &state_contracts,
        contracts,
        prepared.standard.bundle.edition(),
        &summary_catalog,
        &BTreeMap::new(),
    )
    .map_err(AuditError::StateEffectAnalysis)
}

fn analyze_prepared_flow(
    files: &BTreeMap<String, Vec<u8>>,
    profiles: &ResolvedProfiles,
    edition: &str,
    psm: &ProgramSemanticModel,
    semantic: &SemanticAnalysisEvaluation,
    state_effect: &StateEffectAnalysisEvaluation,
    contracts: &ResolvedFunctionContracts,
) -> Result<
    (
        crate::information_flow::InformationFlowPolicy,
        InformationFlowEvaluation,
    ),
    AuditError,
> {
    let policy = load_information_flow_policy(information_flow_policy_sources(files)?)
        .map_err(AuditError::InformationFlowPolicy)?;
    let flow = analyze_information_flow_with_selection(
        psm,
        semantic,
        state_effect,
        &policy,
        contracts,
        edition,
        &selected_flow_scope(profiles),
    )
    .map_err(AuditError::InformationFlowAnalysis)?;
    Ok((policy, flow))
}

fn analyze_prepared_domains(
    prepared: &PreparedAnalysis,
    psm: &ProgramSemanticModel,
) -> Result<(ResolvedFunctionContracts, SemanticAnalysisEvaluation), AuditError> {
    let function_sources = prepared
        .ccg()
        .map(|ccg| function_contract_sources(ccg, &prepared.observed_files))
        .transpose()?
        .unwrap_or_default();
    let mut contracts =
        load_function_contracts(psm, function_sources).map_err(AuditError::FunctionContracts)?;
    if let Some(ccg) = prepared.ccg() {
        bind_native_returns(ccg, &prepared.observed_files, psm, &mut contracts)?;
    }
    let semantic = analyze_program_domains(psm, &contracts, prepared.standard.bundle.edition())
        .map_err(AuditError::SemanticAnalysis)?;
    Ok((contracts, semantic))
}

fn operation_summary_catalog(
    files: &BTreeMap<String, Vec<u8>>,
) -> Result<OperationSummaryCatalog, AuditError> {
    let installed =
        OperationSummaryCatalog::from_json_str(crate::standard::installed_operation_summaries())
            .map_err(StateEffectAnalysisError::OperationSummary)
            .map_err(AuditError::StateEffectAnalysis)?;
    let Some(bytes) = files.get(EFFECT_SUMMARY_AUTHORITY_PATH) else {
        return Ok(installed);
    };
    let source = std::str::from_utf8(bytes)
        .map_err(|_| AuditError::NonUtf8(EFFECT_SUMMARY_AUTHORITY_PATH.into()))?;
    installed
        .with_assumed_catalog(source)
        .map_err(StateEffectAnalysisError::OperationSummary)
        .map_err(AuditError::StateEffectAnalysis)
}

#[allow(clippy::too_many_lines)]
fn observation_only_audit(prepared: &PreparedAnalysis) -> Result<AuditResult, AuditError> {
    let source =
        compile_analysis_source_architecture(prepared, None, &NativeArtifactProjection::default())?;
    let observation_input = analysis_implementation_input(prepared);
    let (psm, psm_failure) = match observe_rust_implementation(&observation_input) {
        Ok(observed) => match compile_analysis_psm(prepared, observation_input, &observed) {
            Ok(psm) => (Some(psm), None),
            Err(error) => (None, Some(format!("program_semantics:{error}"))),
        },
        Err(error) => (None, Some(format!("implementation_observation:{error}"))),
    };
    let (state_effect, state_effect_failure) = psm.as_ref().map_or_else(
        || (None, None),
        |psm| match analyze_observation_state_effect(prepared, psm) {
            Ok(analysis) => (Some(analysis), None),
            Err(error) => (None, Some(format!("state_effect:{error}"))),
        },
    );
    let (declared_source_owners, analysis_source_owners) =
        source_ownership_counts(&prepared.ownerships, &prepared.native_source_ownerships);
    let tests_missing_stable_id = prepared
        .rust_tests
        .iter()
        .filter(|test| !test.is_governed())
        .count();
    let mut unsupported_analysis = source
        .model()
        .unsupported_semantics()
        .iter()
        .map(|value| format!("source_architecture:{value}"))
        .collect::<Vec<_>>();
    if let Some(psm) = &psm {
        unsupported_analysis.extend(
            psm.unsupported_semantics()
                .iter()
                .map(|value| format!("program_semantics:{value}")),
        );
    }
    if let Some(state_effect) = &state_effect {
        unsupported_analysis.extend(
            state_effect
                .model()
                .unsupported_semantics()
                .iter()
                .map(|value| format!("state_effect:{value}")),
        );
    }
    unsupported_analysis.extend(psm_failure);
    unsupported_analysis.extend(state_effect_failure);
    unsupported_analysis.push(format!(
        "governance:{}",
        prepared
            .project_detail
            .as_deref()
            .unwrap_or("authored project conformance is unavailable")
    ));
    if tests_missing_stable_id > 0 {
        unsupported_analysis.push(format!(
            "test_governance:{tests_missing_stable_id} observed Rust tests lack stable Fortress IDs"
        ));
    }
    unsupported_analysis.sort();
    unsupported_analysis.dedup();
    let evaluation_detail = Some(prepared.ccg_compilation.violations().first().map_or_else(
        || {
            prepared
                .project_detail
                .as_deref()
                .unwrap_or("authored project conformance is unavailable")
                .to_owned()
        },
        ToString::to_string,
    ));
    Ok(AuditResult {
        schema_version: AUDIT_RESULT_SCHEMA_VERSION,
        project_id: prepared.project_id().map(str::to_owned),
        governance: AuditGovernance {
            project_authority: prepared.project_state,
            standard_authority: "INSTALLED_UNBOUND".into(),
            declared_source_owners,
            analysis_source_owners,
            observed_tests: prepared.rust_tests.len(),
            tests_missing_stable_id,
        },
        standard: AuditStandard {
            id: prepared.standard.bundle.id().into(),
            edition: prepared.standard.bundle.edition().into(),
            status: prepared.standard.bundle.status().into(),
        },
        snapshot_fingerprint: prepared.source_identity.clone(),
        repository_content_fingerprint: prepared.source_identity.clone(),
        outcome: AuditOutcome::Missing,
        summary: AuditSummary {
            rules_evaluated: 0,
            passed: 0,
            failed: 0,
            unsupported: 0,
            not_applicable: 0,
        },
        finding_governance: evaluate_finding_governance(
            &[],
            None,
            prepared.standard.bundle.id(),
            prepared.standard.bundle.edition(),
        )
        .map_err(AuditError::FindingGovernance)?,
        rules: Vec::new(),
        findings: Vec::new(),
        diagnostics: Vec::new(),
        unsupported_analysis,
        observation: Some(AuditObservationSummary {
            files: prepared.observed_files.len(),
            rust_sources: prepared
                .observed_files
                .keys()
                .filter(|path| {
                    Path::new(path)
                        .extension()
                        .is_some_and(|extension| extension.eq_ignore_ascii_case("rs"))
                })
                .count(),
            psm_symbols: psm.as_ref().map_or(0, |psm| psm.symbols().len()),
            source_artifacts: source.model().artifacts().len(),
            state_effect_functions: state_effect
                .as_ref()
                .map_or(0, |analysis| analysis.model().coverage().functions()),
        }),
        evaluation_detail,
    })
}

fn compile_analysis_source_architecture(
    prepared: &PreparedAnalysis,
    psm: Option<&ProgramSemanticModel>,
    native: &NativeArtifactProjection,
) -> Result<SourceArchitectureEvaluation, AuditError> {
    let governed = prepared.project_id().is_some();
    let responsibilities = prepared
        .ccg()
        .map(|ccg| {
            owned_code_file_responsibilities(
                &prepared.observed_files,
                ccg,
                &prepared.native_source_ownerships,
            )
        })
        .transpose()
        .map_err(|error| AuditError::ContractState(error.into()))?
        .unwrap_or_default();
    let observation_input = analysis_implementation_input(prepared);
    let verification_relationships = prepared
        .ccg()
        .map(source_verification_relationships)
        .transpose()?
        .unwrap_or_default();
    compile_source_architecture(
        &SnapshotSourceArchitecture {
            project_id: prepared.project_id(),
            project_model_authority: if governed {
                "project-model/project-filing-system-v2"
            } else {
                "repository-observation/cargo-analysis-territories-v1"
            },
            files: &prepared.observed_files,
            ownerships: &prepared.ownerships,
            native_source_ownerships: &prepared.native_source_ownerships,
            standard: &prepared.standard,
            native,
        },
        &observation_input,
        &responsibilities,
        &verification_relationships,
        psm,
    )
}

const NATIVE_SOURCE_EXTENSION_OBSERVER: &str = "fortress-core/source-extension-observation-v1";

fn is_native_artifact_path(path: &str) -> bool {
    matches!(
        Path::new(path).extension().and_then(|value| value.to_str()),
        Some("go" | "py")
    )
}

fn physical_code_location(path: &str) -> &str {
    path.rsplit_once("/_code/")
        .map_or(path, |(_, relative)| relative)
}

fn source_artifact_inputs(
    ownerships: &[SourceOwnership],
    native_source_ownerships: &[SourceOwnership],
    responsibilities: &[CodeFileResponsibility],
) -> Vec<SourceArtifactInput> {
    let mut artifacts = ownerships
        .iter()
        .map(|ownership| {
            let path = ownership.source_path();
            let relative = path
                .strip_prefix(ownership.territory_path())
                .unwrap_or(path)
                .trim_start_matches('/');
            let authority = if ownership.authority() == SourceOwnershipAuthority::DeclaredModule {
                SourceArtifactOwnershipAuthority::DeclaredModule
            } else {
                SourceArtifactOwnershipAuthority::CargoAnalysisTerritory
            };
            (
                path,
                SourceArtifactInput::with_ownership_authority(
                    path,
                    ownership.owner(),
                    relative,
                    authority,
                ),
            )
        })
        .collect::<BTreeMap<_, _>>();
    for responsibility in responsibilities {
        let path = responsibility.source_path();
        artifacts.entry(path).or_insert_with(|| {
            SourceArtifactInput::new(
                path,
                responsibility.module_id(),
                physical_code_location(path),
            )
        });
    }
    for ownership in native_source_ownerships {
        let path = ownership.source_path();
        if ownership.basis() == SourceOwnershipBasis::LogicalPathBinding {
            artifacts.insert(
                path,
                SourceArtifactInput::with_project_relative_location(path, ownership.owner()),
            );
        } else {
            artifacts.entry(path).or_insert_with(|| {
                SourceArtifactInput::new(path, ownership.owner(), physical_code_location(path))
            });
        }
    }
    artifacts.into_values().collect()
}

/// Compiles distributed Function Contracts and the snapshot-bound PSM into
/// canonical Semantic Analysis v1 derived information.
///
/// # Errors
///
/// Returns [`AuditError`] for malformed repository authority, unstable source,
/// invalid Function Contracts, PSM failure, or semantic result construction.
pub fn compile_repository_semantic_analysis(
    root: impl AsRef<Path>,
) -> Result<SemanticAnalysisEvaluation, AuditError> {
    let prepared = prepare_audit(root.as_ref())?;
    let ccg = prepared
        .ccg_compilation
        .graph()
        .ok_or_else(|| AuditError::ContractState("prepared audit did not contain a CCG".into()))?;
    compile_analysis_models(&prepared, ccg).map(|models| models.semantic)
}

/// Compiles the repository's canonical State and Effect Analysis v1 result.
///
/// # Errors
///
/// Returns [`AuditError`] for any invalid stabilized input, PSM, Function
/// Contract, State Contract, Semantic Analysis, or State/Effect result.
pub fn compile_repository_state_effect_analysis(
    root: impl AsRef<Path>,
) -> Result<StateEffectAnalysisEvaluation, AuditError> {
    let prepared = prepare_analysis(root.as_ref())?;
    compile_observation_state_effect(&prepared)
}

/// Compiles Module semantic conformance from authored contracts and canonical effects.
///
/// # Errors
///
/// Returns [`AuditError`] for invalid project authority, semantic inputs, policy,
/// architecture realization, or deterministic result construction.
pub fn compile_repository_semantic_conformance(
    root: impl AsRef<Path>,
) -> Result<SemanticConformanceEvaluation, AuditError> {
    let root = root.as_ref();
    let analysis = prepare_analysis(root)?;
    compile_semantic_conformance_from_analysis(root, analysis)
}

fn compile_semantic_conformance_from_analysis(
    root: &Path,
    analysis: PreparedAnalysis,
) -> Result<SemanticConformanceEvaluation, AuditError> {
    let prepared = prepare_audit_from_analysis(root, analysis)?;
    compile_prepared_conformance(&prepared, None, None)
}

/// Evaluates Module policy with the same implementation and ownership as a selected audit.
///
/// # Errors
/// Rejects incomplete registrations, inconsistent source or malformed policy evidence.
pub fn compile_repository_conformance_with_go_workspace_version(
    root: &Path,
    selected: GoWorkspaceSelection<'_>,
    build_context: GoBuildContext,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
    version: u16,
) -> Result<SemanticConformanceEvaluation, AuditError> {
    require_complete_workspace(version)?;
    let (evidence, prepared, _) = prepare_selected_go_workspace_audit(
        root,
        selected,
        build_context,
        collector,
        launch,
        version,
    )?;
    let result = compile_prepared_conformance(
        &prepared,
        evidence.observed.as_ref(),
        Some(GoProgramSelection {
            receipt: &evidence.receipt,
            ownerships: &evidence.native_ownerships,
            tests: &[],
        }),
    )?;
    evidence
        .source
        .revalidate()
        .map_err(native_program_capture_error)?;
    Ok(result)
}

fn compile_prepared_conformance(
    prepared: &PreparedAudit,
    go_implementation: Option<&ObservedImplementation>,
    go_program: Option<GoProgramSelection<'_>>,
) -> Result<SemanticConformanceEvaluation, AuditError> {
    let ccg = prepared
        .ccg_compilation
        .graph()
        .ok_or_else(|| AuditError::ContractState("prepared audit did not contain a CCG".into()))?;
    let observation_input = implementation_input(
        &prepared.snapshot,
        &prepared.observed_files,
        &prepared.ownerships,
    )?;
    let (observed, realization) = reconcile_repository_implementation(
        &prepared.snapshot,
        ccg,
        &prepared.observed_files,
        &prepared.ownerships,
        prepared.standard.bundle.edition(),
        true,
        go_implementation,
    )?;
    let models = compile_analysis_models_from_observed(
        prepared,
        ccg,
        observation_input,
        &observed,
        go_program,
    )?;
    evaluate_semantic_conformance(
        ccg,
        &models.psm,
        models.state_effect.model(),
        &realization,
        &conformance_ownerships(&prepared.ownerships, go_program),
        prepared.standard.bundle.edition(),
    )
    .map_err(AuditError::SemanticConformance)
}

/// Compiles the repository's canonical Information Flow Analysis v2 result.
///
/// # Errors
///
/// Returns [`AuditError`] for any invalid stabilized input, semantic substrate,
/// information-flow policy, Function Contract flow declaration, or result.
pub fn compile_repository_information_flow_analysis(
    root: impl AsRef<Path>,
) -> Result<InformationFlowEvaluation, AuditError> {
    let prepared = prepare_audit(root.as_ref())?;
    compile_prepared_information_flow(&prepared).map(|models| models.information_flow)
}

fn compile_prepared_information_flow(
    prepared: &PreparedAudit,
) -> Result<AnalysisModels, AuditError> {
    let ccg = prepared
        .ccg_compilation
        .graph()
        .ok_or_else(|| AuditError::ContractState("prepared audit did not contain a CCG".into()))?;
    compile_analysis_models(prepared, ccg)
}

/// Explicitly prepares immutable PSM and registered root policy for authoring.
/// This command does not execute project code, accept authority or modify files.
///
/// # Errors
/// Rejects invalid source, authority or policy inputs.
pub fn prepare_repository_flow_authoring(
    root: impl AsRef<Path>,
) -> Result<
    (
        ProgramSemanticModel,
        crate::information_flow::InformationFlowPolicy,
        String,
    ),
    AuditError,
> {
    let prepared = prepare_analysis(root.as_ref())?;
    let observation_input = analysis_implementation_input(&prepared);
    let observed = observe_rust_implementation(&observation_input)
        .map_err(AuditError::ImplementationObservation)?;
    let psm = compile_analysis_psm(&prepared, observation_input, &observed)?;
    let policy =
        load_information_flow_policy(information_flow_policy_sources(&prepared.observed_files)?)
            .map_err(AuditError::InformationFlowPolicy)?;
    let source_ref = certification_source_digest(&prepared.observed_files);
    Ok((psm, policy, source_ref))
}

/// Projects environmental policy from the same bound snapshot as Go audit.
///
/// # Errors
/// Rejects incomplete workspace, authority or evidence bindings.
pub fn compile_repository_environmental_with_go_workspace_version(
    root: &Path,
    selected: GoWorkspaceSelection<'_>,
    build_context: GoBuildContext,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
    version: u16,
) -> Result<EnvironmentalAnalysisEvaluation, AuditError> {
    with_go_projection_stack(
        root,
        selected,
        build_context,
        collector,
        launch,
        version,
        |stack, _| Ok(stack.models.environmental.clone()),
    )
}

/// Compiles the repository's canonical Environmental Analysis v1 result.
///
/// # Errors
///
/// Returns [`AuditError`] for invalid stabilized inputs, semantic substrate,
/// distributed Environment Contracts, or environmental result construction.
pub fn compile_repository_environmental_analysis(
    root: impl AsRef<Path>,
) -> Result<EnvironmentalAnalysisEvaluation, AuditError> {
    let prepared = prepare_audit(root.as_ref())?;
    let ccg = prepared
        .ccg_compilation
        .graph()
        .ok_or_else(|| AuditError::ContractState("prepared audit did not contain a CCG".into()))?;
    compile_analysis_models(&prepared, ccg).map(|models| models.environmental)
}

/// Compiles the repository's canonical Realized BFG v1.
///
/// # Errors
///
/// Returns an audit error for invalid stabilized input, any failed semantic
/// substrate, invalid distributed realization authority, or serialization.
pub fn compile_repository_realized_bfg(
    root: impl AsRef<Path>,
) -> Result<RealizedBehavioralFlowGraph, AuditError> {
    let prepared = prepare_audit(root.as_ref())?;
    compile_prepared_realized_bfg(&prepared)
}

fn compile_prepared_realized_bfg(
    prepared: &PreparedAudit,
) -> Result<RealizedBehavioralFlowGraph, AuditError> {
    let ccg = prepared
        .ccg_compilation
        .graph()
        .ok_or_else(|| AuditError::ContractState("prepared audit did not contain a CCG".into()))?;
    let behavioral_semantics =
        evaluate_behavioral_semantics(ccg, prepared.standard.bundle.edition())
            .map_err(AuditError::BehavioralSemantics)?;
    let models = compile_analysis_models(prepared, ccg)?;
    let sources = behavior_realization_contract_sources(ccg, &prepared.observed_files)?;
    let contracts = load_behavior_realization_contracts(
        ccg,
        behavioral_semantics.graph(),
        &models.psm,
        models.state_effect.model(),
        models.information_flow.model(),
        models.environmental.model(),
        sources,
    )
    .map_err(AuditError::BehaviorRealizationContracts)?;
    evaluate_behavioral_realization_with_selection(
        ccg,
        behavioral_semantics.graph(),
        &models.psm,
        models.semantic.model(),
        models.state_effect.model(),
        models.information_flow.model(),
        models.environmental.model(),
        &contracts,
        prepared.standard.bundle.edition(),
        &selected_behavior_scope(&prepared.profiles),
    )
    .map(|evaluation| evaluation.graph().clone())
    .map_err(AuditError::BehavioralRealization)
}

/// Prepares the recursion-free certification subject and exact Rust test inventory.
///
/// This operation does not execute tests and therefore is not execution evidence.
/// It is intended to bracket the canonical local suite so callers can reject a
/// source mutation between preparation and evidence construction.
///
/// # Errors
///
/// Returns an audit error for unstable repository bytes or invalid test metadata.
pub fn prepare_repository_certification_source(
    root: impl AsRef<Path>,
) -> Result<CertificationSourceIdentity, AuditError> {
    let prepared = prepare_audit(root.as_ref())?;
    Ok(certification_identity_from_tests(
        &prepared.observed_files,
        &prepared.rust_tests,
    ))
}

/// Returns the subject and enabled Test names from the same source inventory.
/// Repeated names are retained for native harness coverage checks.
///
/// # Errors
/// Returns an audit error for unstable repository bytes or invalid test metadata.
pub fn prepare_repository_rust_suite(
    root: impl AsRef<Path>,
) -> Result<(CertificationSourceIdentity, Vec<String>), AuditError> {
    let (identity, tests) = prepare_repository_rust_test_inventory(root)?;
    let mut symbols = tests
        .iter()
        .map(|test| test.symbol().trim_start_matches("r#").to_owned())
        .collect::<Vec<_>>();
    symbols.sort();
    Ok((identity, symbols))
}

/// Returns the exact enabled declarations, including source paths, for comparison
/// with the compiled Cargo test artifacts from this snapshot.
///
/// # Errors
/// Rejects unstable source and invalid Test metadata.
pub fn prepare_repository_rust_test_inventory(
    root: impl AsRef<Path>,
) -> Result<
    (
        CertificationSourceIdentity,
        Vec<crate::rust_test_analyzer::RustTestFact>,
    ),
    AuditError,
> {
    Ok(prepared_rust_test_inventory(prepare_audit(root.as_ref())?))
}

fn prepared_rust_test_inventory(
    prepared: PreparedAudit,
) -> (
    CertificationSourceIdentity,
    Vec<crate::rust_test_analyzer::RustTestFact>,
) {
    let identity =
        certification_identity_from_tests(&prepared.observed_files, &prepared.rust_tests);
    let enabled = prepared
        .rust_tests
        .into_iter()
        .filter(|test| test.eligibility() == RustTestEligibility::Enabled)
        .collect();
    (identity, enabled)
}

fn certification_identity_from_tests(
    files: &SourceView,
    tests: &[crate::rust_test_analyzer::RustTestFact],
) -> CertificationSourceIdentity {
    rust_inventory(certification_source_digest(files), tests)
}

fn rust_inventory(
    digest: String,
    tests: &[crate::rust_test_analyzer::RustTestFact],
) -> CertificationSourceIdentity {
    let mut eligible_test_ids = tests
        .iter()
        .filter(|test| test.eligibility() == RustTestEligibility::Enabled)
        .map(|test| test.id().to_owned())
        .collect::<Vec<_>>();
    let mut ignored_test_ids = tests
        .iter()
        .filter(|test| test.eligibility() == RustTestEligibility::Ignored)
        .map(|test| test.id().to_owned())
        .collect::<Vec<_>>();
    eligible_test_ids.sort();
    eligible_test_ids.dedup();
    ignored_test_ids.sort();
    ignored_test_ids.dedup();
    CertificationSourceIdentity {
        test_inventory_digest: test_inventory_digest(&eligible_test_ids, &ignored_test_ids),
        digest,
        eligible_test_ids,
        ignored_test_ids,
    }
}

/// All exact-snapshot semantic projections and certification products compiled
/// from one shared semantic stack.
pub struct RepositoryCertificationBundle {
    phase_measurements: Vec<EvaluationPhaseMeasurement>,
    projections: BTreeMap<String, String>,
    audit_json: String,
    products: CertificationProducts,
}

impl RepositoryCertificationBundle {
    /// Returns operational producer costs, excluded from all canonical products.
    #[must_use]
    pub fn phase_measurements(&self) -> &[EvaluationPhaseMeasurement] {
        &self.phase_measurements
    }

    /// Returns canonical projections keyed by repository-relative logical path.
    #[must_use]
    pub const fn projections(&self) -> &BTreeMap<String, String> {
        &self.projections
    }

    /// Returns the canonical audit compiled from the same semantic stack.
    #[must_use]
    pub fn audit_json(&self) -> &str {
        &self.audit_json
    }

    /// Returns content-addressed certification products.
    #[must_use]
    pub const fn products(&self) -> &CertificationProducts {
        &self.products
    }

    /// Consumes the bundle and returns certification products.
    #[must_use]
    pub fn into_products(self) -> CertificationProducts {
        self.products
    }
}

/// Complete canonical static projections from one immutable source observation.
/// This contains no new test execution or certification decision.
pub struct RepositoryProjectionBundle {
    /// Exact recursion-free source identity in the certification source domain.
    pub source_ref: String,
    /// Existing canonical logical artifact paths and complete serialized bytes.
    pub projections: BTreeMap<String, String>,
    /// Audit from the same semantic authorities; enforcement is not assurance.
    pub audit_json: String,
    /// Nonsemantic producer costs, separate from canonical artifacts.
    pub phase_measurements: Vec<EvaluationPhaseMeasurement>,
}

/// Constructs static projections once without execution or persistent reuse.
///
/// Independent repeatability consumers must call this in separate cold evaluations.
/// Absence of execution evidence is never upgraded into certification success.
///
/// # Errors
/// Returns the same source, authority and producer failures as ordinary evaluation.
pub fn compile_repository_projection_bundle(
    root: impl AsRef<Path>,
) -> Result<RepositoryProjectionBundle, AuditError> {
    let mut measurements = EvaluationPhaseRecorder::new();
    let prepared = prepare_audit(root.as_ref())?;
    measurements.record("source_preparation");
    let stack = compile_transient_certification_stack(prepared, &mut measurements)?;
    projection_bundle(&stack, measurements)
}

/// Builds the ordinary static projections from a pinned, complete workspace.
///
/// # Errors
/// Rejects unsupported hosts, source drift and inconsistent semantic evidence.
pub fn compile_projection_bundle_with_go_workspace_version(
    root: &Path,
    selected: GoWorkspaceSelection<'_>,
    build_context: GoBuildContext,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
    version: u16,
) -> Result<RepositoryProjectionBundle, AuditError> {
    with_go_projection_stack(
        root,
        selected,
        build_context,
        collector,
        launch,
        version,
        projection_bundle,
    )
}

/// Produce the same portable inspection endpoint for a pinned Go workspace.
/// No project tests or initialization code are executed.
///
/// # Errors
/// Rejects unsupported selection, provider inputs or source drift.
pub fn compile_state_view_with_go_workspace_version(
    root: &Path,
    selected: GoWorkspaceSelection<'_>,
    build_context: GoBuildContext,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
    version: u16,
    selection: Option<(
        &crate::provider_inputs::EvidenceInputSet,
        &mut crate::provider::ProviderAcceptancePolicy,
    )>,
) -> Result<StateView, AuditError> {
    with_go_projection_stack(
        root,
        selected,
        build_context,
        collector,
        launch,
        version,
        |stack, _| {
            let view = empty_state_view(certification_source_digest(&stack.observed_files), None);
            finish_state_view(root, view, stack, selection, None)
        },
    )
}

fn with_go_projection_stack<T>(
    root: &Path,
    selected: GoWorkspaceSelection<'_>,
    build_context: GoBuildContext,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
    version: u16,
    produce: impl FnOnce(&CertificationSemanticStack, EvaluationPhaseRecorder) -> Result<T, AuditError>,
) -> Result<T, AuditError> {
    require_complete_workspace(version)?;
    let mut measurements = EvaluationPhaseRecorder::new();
    let (evidence, prepared, native) = prepare_selected_go_workspace_audit(
        root,
        selected,
        build_context,
        collector,
        launch,
        version,
    )?;
    measurements.record("source_preparation");
    let stack = compile_transient_certification_stack_selected(
        prepared,
        &mut measurements,
        evidence.observed.as_ref(),
        Some(GoProgramSelection {
            receipt: &evidence.receipt,
            ownerships: &evidence.native_ownerships,
            tests: &[],
        }),
        &native,
    )?;
    let bundle = produce(&stack, measurements)?;
    evidence
        .source
        .revalidate()
        .map_err(native_program_capture_error)?;
    Ok(bundle)
}

fn projection_bundle(
    stack: &CertificationSemanticStack,
    mut measurements: EvaluationPhaseRecorder,
) -> Result<RepositoryProjectionBundle, AuditError> {
    let projections = certification_artifacts(stack)?.1;
    let audit_json = stack
        .audit
        .to_json_pretty()
        .map_err(CertificationError::Json)?;
    measurements.record("canonical_serialization");
    Ok(RepositoryProjectionBundle {
        source_ref: certification_source_digest(&stack.observed_files),
        projections,
        audit_json,
        phase_measurements: measurements.finish(),
    })
}

/// Compiles all semantic models once and constructs current certification products.
///
/// The supplied Rust suite execution must have been obtained by the external
/// execution boundary using the exact source identity returned by
/// [`prepare_repository_certification_source`]. Certification itself remains a
/// provider-independent consumer and never launches a shell.
///
/// # Errors
///
/// Returns an audit error for invalid/stale repository semantics, invalid
/// distributed bindings, or Evidence DAG construction failure.
pub fn compile_repository_certification(
    root: impl AsRef<Path>,
    suite_execution: RustSuiteExecution,
) -> Result<CertificationProducts, AuditError> {
    compile_repository_certification_bundle(root, suite_execution)
        .map(RepositoryCertificationBundle::into_products)
}

/// Compiles all canonical semantic projections and certification products from
/// one exact-snapshot semantic stack.
///
/// The bundle allows local issuance to materialize the exact bytes consumed by
/// certification without invoking overlapping generators independently.
///
/// # Errors
///
/// Returns an audit error for invalid/stale repository semantics, invalid
/// distributed bindings, canonical serialization, or Evidence DAG failure.
pub fn compile_repository_certification_bundle(
    root: impl AsRef<Path>,
    suite_execution: RustSuiteExecution,
) -> Result<RepositoryCertificationBundle, AuditError> {
    compile_repository_certification_bundle_with_evidence(root, suite_execution, None)
}

/// Ordinary certification either needs controlled execution or has proven
/// that the subject has no executable responsibility.
pub enum CertificationPreparation {
    /// Execute and recheck the exact source inventory before compilation.
    Rust(
        CertificationSourceIdentity,
        Vec<crate::rust_test_analyzer::RustTestFact>,
    ),
    /// Complete products from verified content obligations.
    Content(Box<RepositoryCertificationBundle>),
}

/// Prepare ordinary certification from one observed repository.
///
/// # Errors
/// Refuses ambiguous content scope, unverified authority and invalid projections.
pub fn prepare_repository_certification(
    root: impl AsRef<Path>,
    selection: Option<ProviderSelection<'_>>,
) -> Result<CertificationPreparation, AuditError> {
    let mut measurements = EvaluationPhaseRecorder::new();
    let prepared = prepare_audit(root.as_ref())?;
    measurements.record("source_preparation");
    if !crate::standard::supports_content(prepared.standard.bundle.edition())
        || !prepared.ownerships.is_empty()
        || !prepared.native_source_ownerships.is_empty()
        || !prepared.rust_tests.is_empty()
    {
        let (source, tests) = prepared_rust_test_inventory(prepared);
        return Ok(CertificationPreparation::Rust(source, tests));
    }
    let stack = compile_transient_certification_stack(prepared, &mut measurements)?;
    let source = certification_identity_from_tests(&stack.observed_files, &stack.rust_tests);
    let assessment = stack.evaluation.content().ok_or_else(|| {
        AuditError::ContractState("content-only applicability is not established".into())
    })?;
    // Physical Code also requires execution when no tests or explicit
    // ownership claims were discovered during initial preparation.
    if assessment.execution_scope == crate::placement::ExecutionScope::Executable {
        return Ok(CertificationPreparation::Rust(source, stack.rust_tests));
    }
    if assessment.execution_scope != crate::placement::ExecutionScope::ContentOnly
        || assessment.observations.is_empty()
    {
        return Err(AuditError::ContractState(
            "content-only applicability is not established".into(),
        ));
    }
    if !stack.rust_tests.is_empty()
        || !source.eligible_test_ids.is_empty()
        || !source.ignored_test_ids.is_empty()
    {
        return Err(AuditError::Certification(
            CertificationError::InvalidSuiteExecution,
        ));
    }
    let mut bundle = certification_bundle_from_stack_with_suite(
        &stack,
        assessment,
        &source,
        selection.map(|inputs| (root.as_ref(), inputs)),
        |input, _, _, pending| {
            crate::certification::compile_content_certification(input, pending)
                .map_err(AuditError::Certification)
        },
    )?;
    measurements.record("certification_products_and_serialization");
    bundle.phase_measurements = measurements.finish();
    Ok(CertificationPreparation::Content(Box::new(bundle)))
}

/// Use the same explicit input selection and host admission as State View.
/// Native suite coverage remains independently mandatory.
///
/// # Errors
/// Also rejects mismatched provider bindings and changed retained reports.
pub fn compile_repository_certification_bundle_with_evidence(
    root: impl AsRef<Path>,
    suite_execution: RustSuiteExecution,
    selection: Option<ProviderSelection<'_>>,
) -> Result<RepositoryCertificationBundle, AuditError> {
    let mut measurements = EvaluationPhaseRecorder::new();
    let prepared = prepare_audit(root.as_ref())?;
    measurements.record("source_preparation");
    let stack = compile_transient_certification_stack(prepared, &mut measurements)?;
    let mut bundle = certification_bundle_from_stack(
        &stack,
        suite_execution,
        selection.map(|inputs| (root.as_ref(), inputs)),
    )?;
    measurements.record("certification_products_and_serialization");
    bundle.phase_measurements = measurements.finish();
    Ok(bundle)
}

/// Compiles the ordinary shared Snapshot projections from a source-bound Go CCG.
///
/// The Go Test frontend was independently authenticated by
/// [`compile_repository_go_ccg`]. This path reselects the physical Snapshot and
/// runs the same semantic stack as the repository projection command. It does
/// not admit native Test execution or make unsupported Go semantics pass.
///
/// # Errors
/// Refuses stale Go source, substituted CCG facts, or failed shared evaluation.
pub fn compile_repository_go_projection_bundle(
    root: impl AsRef<Path>,
    go_ccg: &RepositoryGoCcgPreparation,
) -> Result<RepositoryProjectionBundle, AuditError> {
    let mut measurements = EvaluationPhaseRecorder::new();
    let (stack, physical) =
        compile_source_bound_go_stack(root.as_ref(), go_ccg, &mut measurements)?;
    let bundle = projection_bundle(&stack, measurements)?;
    physical.revalidate()?;
    Ok(bundle)
}

/// Computes static projections from a pinned production graph and native
/// selected Test declarations. No suite execution or issuance is admitted.
///
/// # Errors
/// Rejects inconsistent source, selection, toolchain, or governance facts.
pub fn compile_repository_go_projection_bundle_with_workspace_version(
    root: &Path,
    go_ccg: &RepositoryGoCcgPreparation,
    toolchain: &str,
    test_inventories: &[GoSelectedTestInventory],
    workspace: GoCertificationWorkspace<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
    version: u16,
) -> Result<RepositoryProjectionBundle, AuditError> {
    compile_repository_go_projections_with_generated(
        root,
        go_ccg,
        toolchain,
        test_inventories,
        workspace,
        launch,
        version,
        &[],
    )
}

/// Computes the selected static stack with host-attributed generated outputs.
/// This selection does not participate in certification or execution evidence.
///
/// # Errors
/// Refuses stale generated outputs, non-artifacts or invalid native selections.
#[allow(clippy::too_many_arguments)]
pub fn compile_repository_go_projections_with_generated(
    root: &Path,
    go_ccg: &RepositoryGoCcgPreparation,
    toolchain: &str,
    test_inventories: &[GoSelectedTestInventory],
    workspace: GoCertificationWorkspace<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
    version: u16,
    generated: &[GeneratedArtifactInput<'_>],
) -> Result<RepositoryProjectionBundle, AuditError> {
    with_selected_test_stack(
        go_ccg.analysis(root)?,
        root,
        go_ccg,
        toolchain,
        test_inventories,
        workspace,
        launch,
        version,
        generated,
        projection_bundle,
    )
}

/// Capture State View with selected Test declarations and explicit retained inputs.
/// Discovery alone supplies no execution evidence.
///
/// # Errors
/// Rejects mismatched observations, authority, source or provider inputs.
#[allow(clippy::too_many_arguments)]
pub fn compile_state_view_with_workspace_tests(
    root: &Path,
    go_ccg: &RepositoryGoCcgPreparation,
    toolchain: &str,
    test_inventories: &[GoSelectedTestInventory],
    workspace: GoCertificationWorkspace<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
    version: u16,
    selection: Option<(
        &crate::provider_inputs::EvidenceInputSet,
        &mut crate::provider::ProviderAcceptancePolicy,
    )>,
) -> Result<StateView, AuditError> {
    with_workspace_test_view(
        root,
        go_ccg,
        toolchain,
        test_inventories,
        workspace,
        launch,
        version,
        selection,
        |view| view,
    )
}

// Keep both physical source guards alive through the caller's operation.
// No result escapes if either source or authored authority changed.
#[allow(clippy::too_many_arguments)]
pub(crate) fn with_workspace_test_view<T>(
    root: &Path,
    go_ccg: &RepositoryGoCcgPreparation,
    toolchain: &str,
    test_inventories: &[GoSelectedTestInventory],
    workspace: GoCertificationWorkspace<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
    version: u16,
    selection: Option<(
        &crate::provider_inputs::EvidenceInputSet,
        &mut crate::provider::ProviderAcceptancePolicy,
    )>,
    use_view: impl FnOnce(StateView) -> T,
) -> Result<T, AuditError> {
    with_selected_test_stack(
        go_ccg.analysis(root)?,
        root,
        go_ccg,
        toolchain,
        test_inventories,
        workspace,
        launch,
        version,
        &[],
        |stack, _| {
            let view = empty_state_view(certification_source_digest(&stack.observed_files), None);
            finish_state_view(root, view, stack, selection, None).map(use_view)
        },
    )
}

#[allow(clippy::too_many_arguments)]
fn with_selected_test_stack<T>(
    analysis: PreparedAnalysis,
    root: &Path,
    go_ccg: &RepositoryGoCcgPreparation,
    toolchain: &str,
    test_inventories: &[GoSelectedTestInventory],
    workspace: GoCertificationWorkspace<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
    version: u16,
    generated: &[GeneratedArtifactInput<'_>],
    produce: impl FnOnce(&CertificationSemanticStack, EvaluationPhaseRecorder) -> Result<T, AuditError>,
) -> Result<T, AuditError> {
    let mut measurements = EvaluationPhaseRecorder::new();
    let evidence = observe_test_workspace(
        root,
        go_ccg,
        toolchain,
        test_inventories,
        workspace,
        launch,
        version,
    )?;
    let (stack, physical) = compile_source_bound_go_stack_selected(
        analysis,
        root,
        go_ccg,
        &mut measurements,
        Some((&evidence, test_inventories)),
        generated,
    )?;
    if !all_artifacts_present(
        stack.source_architecture.model(),
        generated.iter().map(|entry| entry.path),
    ) {
        return Err(AuditError::InputMismatch(
            "generated output lacks source artifact membership".into(),
        ));
    }
    let bundle = produce(&stack, measurements)?;
    physical.revalidate()?;
    evidence
        .source
        .revalidate()
        .map_err(native_program_capture_error)?;
    Ok(bundle)
}

/// Compiles shared repository Certification with complete governed Go execution.
///
/// The Go suite is admitted under the same exact Snapshot and authored authority
/// as the independent Go CCG. Unsupported Go semantic obligations remain Missing.
///
/// # Errors
/// Refuses stale source, substituted suite identities or invalid shared evidence.
pub fn compile_repository_go_certification_bundle(
    root: impl AsRef<Path>,
    go_ccg: &RepositoryGoCcgPreparation,
    suite_execution: GoSuiteExecution,
) -> Result<RepositoryCertificationBundle, AuditError> {
    compile_repository_go_certification_bundle_with_evidence(root, go_ccg, suite_execution, None)
}

/// Use the same explicit input selection and host admission as State View.
/// Native suite coverage remains independently mandatory.
///
/// # Errors
/// Also rejects mismatched provider bindings and changed retained reports.
pub fn compile_repository_go_certification_bundle_with_evidence(
    root: impl AsRef<Path>,
    go_ccg: &RepositoryGoCcgPreparation,
    suite_execution: GoSuiteExecution,
    selection: Option<ProviderSelection<'_>>,
) -> Result<RepositoryCertificationBundle, AuditError> {
    compile_repository_go_certification_bundle_selected(
        root.as_ref(),
        go_ccg,
        suite_execution,
        None,
        None,
        selection,
    )
}

/// Compiler inputs that must match the controlled native suite.
pub struct GoCertificationWorkspace<'a> {
    /// Authored workspace and target.
    pub selected: GoWorkspaceSelection<'a>,
    /// Exact implementation build selection.
    pub build_context: GoBuildContext,
    /// Registered compiler worker.
    pub collector: &'a GoCollectorPin<'a>,
}

/// Compiles shared Certification with both complete native Go Tests and pinned
/// v8 compiler-derived implementation facts from the same physical Snapshot.
/// The workspace observer covers production packages; the suite covers every
/// authored package, including packages containing only Tests.
///
/// # Errors
/// Refuses source, authority, Go toolchain or package closure substitution,
/// stale Test evidence, invalid observation, or failed shared evaluation.
pub fn compile_repository_go_certification_bundle_with_workspace_v8(
    root: &Path,
    go_ccg: &RepositoryGoCcgPreparation,
    suite_execution: GoSuiteExecution,
    test_inventories: &[GoSelectedTestInventory],
    workspace: GoCertificationWorkspace<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
) -> Result<RepositoryCertificationBundle, AuditError> {
    compile_repository_go_certification_bundle_with_workspace_version(
        root,
        go_ccg,
        suite_execution,
        test_inventories,
        workspace,
        launch,
        8,
    )
}

/// Applies the selected complete workspace protocol to the same governed source.
///
/// # Errors
/// Refuses incomplete coverage, invalid evidence or source drift.
pub fn compile_repository_go_certification_bundle_with_workspace_version(
    root: &Path,
    go_ccg: &RepositoryGoCcgPreparation,
    suite_execution: GoSuiteExecution,
    test_inventories: &[GoSelectedTestInventory],
    workspace: GoCertificationWorkspace<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
    version: u16,
) -> Result<RepositoryCertificationBundle, AuditError> {
    compile_repository_workspace_suites(
        root,
        go_ccg,
        suite_execution,
        None,
        test_inventories,
        workspace,
        launch,
        version,
    )
}

/// Resolve selected native suites against a single source-bound semantic stack.
/// The optional Cargo record has its own current inventory and provider envelope.
///
/// # Errors
/// Rejects mismatched execution, selection, authority or source.
#[allow(clippy::too_many_arguments)]
pub fn compile_repository_workspace_suites(
    root: &Path,
    go_ccg: &RepositoryGoCcgPreparation,
    suite_execution: GoSuiteExecution,
    cargo: Option<&RustSuiteExecution>,
    test_inventories: &[GoSelectedTestInventory],
    workspace: GoCertificationWorkspace<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
    version: u16,
) -> Result<RepositoryCertificationBundle, AuditError> {
    compile_repository_workspace_suites_with_evidence(
        root,
        go_ccg,
        suite_execution,
        cargo,
        test_inventories,
        workspace,
        launch,
        version,
        None,
    )
}

/// Use the same explicit input selection and host admission as State View.
/// Native suite coverage remains independently mandatory.
///
/// # Errors
/// Also rejects mismatched provider bindings and changed retained reports.
#[allow(clippy::too_many_arguments)]
pub fn compile_repository_workspace_suites_with_evidence(
    root: &Path,
    go_ccg: &RepositoryGoCcgPreparation,
    suite_execution: GoSuiteExecution,
    cargo: Option<&RustSuiteExecution>,
    test_inventories: &[GoSelectedTestInventory],
    workspace: GoCertificationWorkspace<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
    version: u16,
    selection: Option<ProviderSelection<'_>>,
) -> Result<RepositoryCertificationBundle, AuditError> {
    suite_execution
        .validate()
        .map_err(AuditError::Certification)?;
    let selection_digest = crate::go_suite::selected_inventory_digest(test_inventories)
        .map_err(|error| AuditError::InputMismatch(error.to_string().into()))?;
    if suite_execution.canonical_unfiltered
        && !test_inventories
            .iter()
            .all(GoSelectedTestInventory::test_main_preserves_selection)
    {
        return Err(AuditError::InputMismatch(
            "Go TestMain selection lacks unfiltered dispatch evidence".into(),
        ));
    }
    if test_inventories.len() != suite_execution.packages.len()
        || selection_digest != suite_execution.selection_digest
        || test_inventories
            .iter()
            .zip(&suite_execution.packages)
            .any(|(inventory, package)| {
                inventory.package_path() != package.package
                    || inventory.native_list_digest() != package.native_list_digest
            })
    {
        return Err(AuditError::InputMismatch(
            "Go Test import inventories differ from native suite package closure".into(),
        ));
    }
    let evidence = observe_test_workspace(
        root,
        go_ccg,
        &suite_execution.toolchain,
        test_inventories,
        workspace,
        launch,
        version,
    )?;
    if test_inventories.iter().any(|inventory| {
        suite_execution
            .package_paths
            .binary_search_by(|path| path.as_str().cmp(inventory.package_path()))
            .is_err()
    }) {
        return Err(AuditError::InputMismatch(
            "Go native suite package paths differ from Test selection".into(),
        ));
    }
    let bundle = compile_repository_go_certification_bundle_selected(
        root,
        go_ccg,
        suite_execution,
        Some((&evidence, test_inventories)),
        cargo,
        selection,
    )?;
    evidence
        .source
        .revalidate()
        .map_err(native_program_capture_error)?;
    Ok(bundle)
}

fn observe_test_workspace<'a>(
    root: &'a Path,
    go_ccg: &RepositoryGoCcgPreparation,
    toolchain: &str,
    test_inventories: &[GoSelectedTestInventory],
    workspace: GoCertificationWorkspace<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
    version: u16,
) -> Result<GoWorkspaceSnapshotEvidence<'a>, AuditError> {
    let GoCertificationWorkspace {
        selected,
        build_context,
        collector,
    } = workspace;
    if !matches!(version, 8 | 9) {
        return Err(AuditError::InputMismatch(
            "complete Go workspace protocol required".into(),
        ));
    }
    require_suite_build(&build_context)?;
    let mut evidence = crate::go_observation::observe_workspace_with_authority(
        root,
        selected,
        build_context,
        collector,
        launch,
        version,
        NativeAuthorityScope::DependenciesWithTests(&go_ccg.selected_go_tests),
    )
    .map_err(|error| AuditError::InputMismatch(error.to_string().into()))?;
    require_suite_packages(
        &evidence.receipt,
        evidence.observed.is_some(),
        toolchain,
        test_inventories,
    )?;
    let workspace_modules = selected
        .members
        .iter()
        .map(|member| member.module_path)
        .collect::<Vec<_>>();
    evidence
        .admit_test_imports(test_inventories, &workspace_modules)
        .map_err(|error| AuditError::InputMismatch(error.to_string().into()))?;
    Ok(evidence)
}

fn require_suite_build(build_context: &GoBuildContext) -> Result<(), AuditError> {
    // The controlled suite runs native Go with the default gc/amd64 v1
    // production context, no user tags, and cgo disabled. A separately
    // registered collector must select those same implementation files.
    if build_context.compiler != "gc"
        || build_context.release_minor != 22
        || build_context.cgo_enabled
        || build_context.test_mode != GoBuildTestMode::ProductionOnly
        || !build_context.custom_tags.is_empty()
        || build_context.tool_tags.len() != 1
        || build_context.tool_tags[0] != "amd64.v1"
    {
        return Err(AuditError::InputMismatch(
            "Go analysis build context differs from the native suite context".into(),
        ));
    }
    Ok(())
}
fn require_suite_packages(
    receipt: &GoNativeWorkspaceObservation,
    observed: bool,
    toolchain: &str,
    test_inventories: &[GoSelectedTestInventory],
) -> Result<(), AuditError> {
    if !observed
        || !receipt.matches_native_toolchain(toolchain)
        || receipt
            .selected_library_package_paths()
            .map_err(|error| AuditError::InputMismatch(error.to_string().into()))?
            .iter()
            .any(|package| {
                test_inventories
                    .binary_search_by(|inventory| inventory.package_path().cmp(package.as_str()))
                    .is_err()
            })
    {
        return Err(AuditError::InputMismatch(
            "Go implementation observation differs from the native suite toolchain or packages"
                .into(),
        ));
    }
    Ok(())
}

fn compile_repository_go_certification_bundle_selected(
    root: &Path,
    go_ccg: &RepositoryGoCcgPreparation,
    suite_execution: GoSuiteExecution,
    observation: Option<(&GoWorkspaceSnapshotEvidence<'_>, &[GoSelectedTestInventory])>,
    cargo: Option<&RustSuiteExecution>,
    selection: Option<ProviderSelection<'_>>,
) -> Result<RepositoryCertificationBundle, AuditError> {
    if suite_execution.certification_source_digest != go_ccg.source().digest
        || suite_execution.test_inventory_digest != go_ccg.source().test_inventory_digest
        || suite_execution.eligible_test_ids != go_ccg.source().eligible_test_ids
        || suite_execution.ignored_test_ids != go_ccg.source().ignored_test_ids
        || suite_execution.source_view_digest != go_ccg.source_view_digest()
        || suite_execution.authority_digest != go_ccg.authority_digest()
    {
        return Err(AuditError::InputMismatch(
            "Go suite differs from the source-bound CCG inventory".into(),
        ));
    }
    let mut measurements = EvaluationPhaseRecorder::new();
    let (stack, physical) = compile_source_bound_go_stack_selected(
        go_ccg.analysis(root)?,
        root,
        go_ccg,
        &mut measurements,
        observation,
        &[],
    )?;
    let mut bundle = certification_bundle_from_stack_go(
        &stack,
        suite_execution,
        go_ccg.source(),
        go_ccg.authority_digest(),
        cargo,
        selection.map(|inputs| (root, inputs)),
    )?;
    physical.revalidate()?;
    measurements.record("certification_products_and_serialization");
    bundle.phase_measurements = measurements.finish();
    Ok(bundle)
}

fn compile_source_bound_go_stack<'a>(
    root: &'a Path,
    go_ccg: &RepositoryGoCcgPreparation,
    measurements: &mut EvaluationPhaseRecorder,
) -> Result<(CertificationSemanticStack, GoWorkspaceAuthoredSource<'a>), AuditError> {
    compile_source_bound_go_stack_selected(
        go_ccg.analysis(root)?,
        root,
        go_ccg,
        measurements,
        None,
        &[],
    )
}

fn compile_source_bound_go_stack_selected<'a>(
    analysis: PreparedAnalysis,
    root: &'a Path,
    go_ccg: &RepositoryGoCcgPreparation,
    measurements: &mut EvaluationPhaseRecorder,
    observation: Option<(&GoWorkspaceSnapshotEvidence<'_>, &[GoSelectedTestInventory])>,
    generated: &[GeneratedArtifactInput<'_>],
) -> Result<(CertificationSemanticStack, GoWorkspaceAuthoredSource<'a>), AuditError> {
    let physical = GoWorkspaceAuthoredSource::capture_for_test_discovery(root)?;
    if physical.source_view_digest() != go_ccg.source_view_digest()
        || physical.authority_digest() != go_ccg.authority_digest()
        || certification_source_digest(physical.source_files()) != go_ccg.source().digest
    {
        return Err(AuditError::InputMismatch(
            "Go CCG no longer matches the physical Snapshot".into(),
        ));
    }
    if certification_source_digest(&analysis.observed_files) != go_ccg.source().digest {
        return Err(AuditError::InputMismatch(
            "Go CCG no longer matches ordinary Certification source".into(),
        ));
    }
    let source_manifest_digest = analysis.source_manifest.entries_digest().to_owned();
    let source_identity = analysis.source_identity.clone();
    let prepared = prepare_audit_from_analysis(root, analysis)?;
    let selected_ccg = prepared.ccg_compilation.graph().ok_or_else(|| {
        AuditError::ContractState("Go Test facts did not compile a repository CCG".into())
    })?;
    if selected_ccg
        .digest()
        .map_err(|error| AuditError::ContractState(error.to_string().into()))?
        != go_ccg
            .ccg()
            .digest()
            .map_err(|error| AuditError::ContractState(error.to_string().into()))?
    {
        return Err(AuditError::InputMismatch(
            "Go CCG changed during Snapshot preparation".into(),
        ));
    }
    measurements.record("source_preparation");
    let stack = if let Some((evidence, inventories)) = observation {
        let selected_facts = crate::go_test_analyzer::observe_go_test_governance(
            inventories,
            physical.source_files(),
        )
        .map_err(|error| AuditError::InputMismatch(error.to_string().into()))?;
        let actual = selected_facts
            .iter()
            .filter_map(crate::go_test_analyzer::GoTestGovernanceFact::governed_fact)
            .collect::<BTreeSet<_>>();
        if actual.len() != selected_facts.len()
            || actual.len() != go_ccg.selected_go_tests.len()
            || !go_ccg
                .selected_go_tests
                .iter()
                .all(|fact| actual.contains(fact))
        {
            return Err(AuditError::InputMismatch(
                "Go workspace Test declarations differ from CCG".into(),
            ));
        }
        if evidence.source.view.digest() != physical.source_view_digest()
            || evidence.source.binding.authority_digest != physical.authority_digest()
            || !evidence.receipt.matches_actual_source(
                evidence.source.view.digest(),
                &evidence.source.binding.authority_digest,
            )
            || evidence.source.binding.source_manifest_digest != source_manifest_digest
            || evidence.source.binding.source_fingerprint != source_identity
            || evidence
                .observed
                .as_ref()
                .is_some_and(|observed| observed.snapshot_fingerprint() != source_identity)
        {
            return Err(AuditError::InputMismatch(
                "Go implementation observation differs from the source-bound CCG".into(),
            ));
        }
        let binding = NativeRegionContext {
            actual: true,
            view: &prepared.observed_files,
            manifest_ref: &source_manifest_digest,
            authority_ref: physical.authority_digest(),
        };
        let mut native = workspace_artifacts(&binding, &evidence.receipt, inventories)?;
        native.bind_generated(&prepared.observed_files, generated)?;
        compile_transient_certification_stack_selected(
            prepared,
            measurements,
            evidence.observed.as_ref(),
            Some(GoProgramSelection {
                receipt: &evidence.receipt,
                ownerships: &evidence.native_ownerships,
                tests: inventories,
            }),
            &native,
        )?
    } else {
        compile_transient_certification_stack(prepared, measurements)?
    };
    Ok((stack, physical))
}

fn certification_bundle_from_stack(
    stack: &CertificationSemanticStack,
    suite_execution: RustSuiteExecution,
    selection: SelectedApplicationInputs<'_>,
) -> Result<RepositoryCertificationBundle, AuditError> {
    let provider_source =
        certification_identity_from_tests(&stack.observed_files, &stack.rust_tests);
    certification_bundle_from_stack_with_suite(
        stack,
        suite_execution,
        &provider_source,
        selection,
        |input, source, binding, pending| {
            let common = if input.suite_execution.certification_source_digest == source.digest
                && input.suite_execution.test_inventory_digest == source.test_inventory_digest
                && input.suite_execution.eligible_test_ids == source.eligible_test_ids
                && input.suite_execution.ignored_test_ids == source.ignored_test_ids
            {
                Some(
                    crate::provider::normalize_controlled_cargo(
                        &input.suite_execution,
                        source,
                        binding,
                    )
                    .map_err(|error| AuditError::ContractState(error.to_string().into()))?
                    .0,
                )
            } else {
                None
            };
            crate::certification::compile_certification_with_pending_native(
                input,
                hybrid_content(stack)?,
                pending,
                common.as_ref().map(|envelope| (source, binding, envelope)),
            )
            .map_err(AuditError::Certification)
        },
    )
}

// Keep the observed collection inventory independent of suite identity.
// Historical and executable-only subjects retain their original evidence shape.
fn hybrid_content(
    stack: &CertificationSemanticStack,
) -> Result<Option<serde_json::Value>, AuditError> {
    stack
        .evaluation
        .content()
        .filter(|assessment| !assessment.observations.is_empty())
        .map(serde_json::to_value)
        .transpose()
        .map_err(|error| AuditError::ContractState(error.to_string().into()))
}

fn certification_bundle_from_stack_go(
    stack: &CertificationSemanticStack,
    suite_execution: GoSuiteExecution,
    provider_source: &CertificationSourceIdentity,
    expected_authored_authority: &str,
    cargo: Option<&RustSuiteExecution>,
    selection: SelectedApplicationInputs<'_>,
) -> Result<RepositoryCertificationBundle, AuditError> {
    let expected_application_authority = format!(
        "sha256:{:x}",
        Sha256::digest(
            crate::declaration::canonical(&application_authority_preimage(stack)?)
                .map_err(|error| AuditError::ContractState(error.to_string().into()))?
        )
    );
    certification_bundle_from_stack_with_suite(
        stack,
        suite_execution,
        provider_source,
        selection,
        |input, source, binding, pending| {
            let common = if input.suite_execution.certification_source_digest == source.digest
                && input.suite_execution.test_inventory_digest == source.test_inventory_digest
                && input.suite_execution.eligible_test_ids == source.eligible_test_ids
                && input.suite_execution.ignored_test_ids == source.ignored_test_ids
            {
                Some(
                    crate::provider::normalize_controlled_go_reconciled(
                        &input.suite_execution,
                        source,
                        binding,
                        expected_authored_authority,
                        &expected_application_authority,
                    )
                    .map_err(|error| AuditError::ContractState(error.to_string().into()))?
                    .0,
                )
            } else {
                None
            };
            if let Some(envelope) = common.as_ref() {
                let rust = cargo.map(|_| {
                    certification_identity_from_tests(&stack.observed_files, &stack.rust_tests)
                });
                crate::certification::compile_certification_go_with_reconciled_provider(
                    cargo.zip(rust.as_ref()),
                    input,
                    hybrid_content(stack)?,
                    pending,
                    source,
                    binding,
                    expected_authored_authority,
                    &expected_application_authority,
                    envelope,
                )
            } else {
                if cargo.is_some() {
                    return Err(AuditError::InputMismatch(
                        "Go provider unavailable for mixed execution".into(),
                    ));
                }
                crate::certification::compile_certification_go_with_pending_native(
                    input,
                    hybrid_content(stack)?,
                    pending,
                    None,
                )
            }
            .map_err(AuditError::Certification)
        },
    )
}

#[allow(clippy::too_many_lines)]
fn certification_bundle_from_stack_with_suite<S: Serialize>(
    stack: &CertificationSemanticStack,
    suite_execution: S,
    provider_source: &CertificationSourceIdentity,
    selection: SelectedApplicationInputs<'_>,
    compile: impl FnOnce(
        &CertificationInput<S>,
        &CertificationSourceIdentity,
        &crate::declaration::DeclarationBinding,
        &crate::certification::ExternalRequirements,
    ) -> Result<CertificationProducts, AuditError>,
) -> Result<RepositoryCertificationBundle, AuditError> {
    let source_digest = certification_source_digest(&stack.observed_files);
    let (artifacts, mut projections) = certification_artifacts(stack)?;
    let application = assess_selected_application(stack, &projections, selection, None)?;
    for (path, bytes) in [
        (
            "_info/conformance_declaration.json",
            application.declaration.to_canonical_bytes(),
        ),
        (
            "_info/profile_assessment.json",
            application.assessment.to_canonical_bytes(),
        ),
    ] {
        let bytes = bytes.map_err(|e| AuditError::ContractState(e.to_string().into()))?;
        projections.insert(
            path.into(),
            String::from_utf8(bytes)
                .map_err(|e| AuditError::ContractState(e.to_string().into()))?,
        );
    }
    let audit_json = stack
        .audit
        .to_json_pretty()
        .map_err(CertificationError::Json)
        .map_err(AuditError::Certification)?;
    let rules = stack
        .evaluation
        .rules()
        .iter()
        .filter_map(|execution| {
            if !execution.applicable() {
                return None;
            }
            let result = match execution.state() {
                crate::evaluation::RuleExecutionState::Passed => EvidenceResult::Pass,
                crate::evaluation::RuleExecutionState::Failed => EvidenceResult::Fail,
                crate::evaluation::RuleExecutionState::Unsupported => EvidenceResult::Unsupported,
                crate::evaluation::RuleExecutionState::NotApplicable => return None,
            };
            let mut finding_fingerprints = stack
                .evaluation
                .findings()
                .iter()
                .filter(|finding| finding.rule_id() == execution.rule_id())
                .map(|finding| finding.finding_fingerprint().to_owned())
                .collect::<Vec<_>>();
            finding_fingerprints.sort();
            Some(RuleEvidenceInput {
                rule_id: execution.rule_id().to_owned(),
                result,
                current: true,
                finding_fingerprints,
                finding_governance: stack
                    .finding_governance
                    .findings()
                    .iter()
                    .filter(|finding| finding.rule_id() == execution.rule_id())
                    .cloned()
                    .collect(),
                input_refs: Vec::new(),
            })
        })
        .collect();
    let requirements = stack
        .ccg
        .requirements()
        .iter()
        .map(|(id, requirement)| RequirementEvidenceInput {
            feature_id: requirement.feature().to_owned(),
            requirement_id: id.clone(),
            test_ids: requirement.tests().to_vec(),
        })
        .collect();
    let (generated_verification, behavioral_projection, behavioral_realizations) =
        certification_behavior_inputs(stack)?;
    let verification_bindings =
        certification_verification_bindings(&stack.ccg, &stack.observed_files)?;
    let trusted_assertions = certification_trusted_assertions(stack)?;
    let supplied = stack
        .observed_files
        .get("engine/standard_registry/_data/cert_full_snapshot_v1.json");
    let profile_bytes = if crate::standard::supports_content(stack.standard.edition()) {
        let installed = crate::standard::INSTALLED_CERTIFICATION_PROFILE;
        if stack.standard.digest()
            != installed_edition(Some(
                if stack.standard.edition() == crate::standard::CI_EDITION {
                    CI_MANIFEST
                } else if stack.standard.edition() == crate::standard::DOCS_EDITION {
                    DOCS_MANIFEST
                } else {
                    CONTENT_MANIFEST
                },
            ))?
            .bundle
            .digest()
            || supplied.is_some_and(|bytes| bytes.as_slice() != installed)
        {
            return Err(AuditError::ContractState(
                "content Standard or profile differs from installed authority".into(),
            ));
        }
        installed
    } else {
        supplied
            .ok_or_else(|| {
                AuditError::ContractState("missing CERT-FULL-SNAPSHOT-V1 authority".into())
            })?
            .as_slice()
    };
    crate::wire::reject_duplicate_json_keys_bytes(profile_bytes)
        .map_err(CertificationError::Json)
        .map_err(AuditError::Certification)?;
    let profile: CertificationProfile = serde_json::from_slice(profile_bytes)
        .map_err(CertificationError::Json)
        .map_err(AuditError::Certification)?;
    let mut applicable_rules = stack
        .evaluation
        .rules()
        .iter()
        .filter(|execution| execution.applicable())
        .map(|execution| execution.rule_id().to_owned())
        .collect::<Vec<_>>();
    applicable_rules.sort();
    let available_assurance_evidence = if stack.semantic_conformance.model().defeaters().is_empty()
    {
        stack
            .profiles
            .required_evidence()
            .iter()
            .map(|requirement| requirement.id().to_owned())
            .collect()
    } else {
        BTreeSet::new()
    };
    let certification_input = CertificationInput {
        project_id: stack.snapshot.project_id().to_owned(),
        source_digest,
        standard: StandardIdentity {
            id: stack.standard.id().to_owned(),
            edition: stack.standard.edition().to_owned(),
        },
        finding_governance_digest: stack.finding_governance_authority_digest.clone(),
        profile,
        artifacts,
        defeaters: stack.semantic_conformance.model().defeaters().to_vec(),
        applicable_rules,
        assurance_requirements: stack.profiles.required_evidence().to_vec(),
        available_assurance_evidence,
        rules,
        requirements,
        suite_execution,
        behavioral_realizations,
        generated_verification,
        verification_bindings,
        trusted_assertions,
        behavioral_projection,
    };
    let pending_native = crate::certification::external_requirements(
        stack
            .ccg
            .requirements()
            .iter()
            .filter_map(|(id, r)| r.external_verification().map(|_| id.as_str())),
        &application,
    )
    .map_err(AuditError::Certification)?;
    let mut products = compile(
        &certification_input,
        provider_source,
        &application.declaration.binding,
        &pending_native,
    )?;
    products
        .retain_assessment_replay(
            &application,
            &stack.portable_authority,
            &portable_audit(stack)?,
        )
        .map_err(AuditError::Certification)?;
    Ok(RepositoryCertificationBundle {
        phase_measurements: Vec::new(),
        projections,
        audit_json,
        products,
    })
}

struct CertificationSemanticStack {
    ownerships: Vec<SourceOwnership>,
    portable_authority: serde_json::Value,
    observed_files: SourceView,
    rust_tests: Vec<crate::rust_test_analyzer::RustTestFact>,
    standard: StandardBundle,
    snapshot: RepositorySnapshot,
    ccg: ContractCoherencyGraph,
    intended_bfg: IntendedBehavioralFlowGraph,
    models: AnalysisModels,
    realized: BehavioralRealizationEvaluation,
    reference_resolution: ReferenceResolutionEvaluation,
    source_architecture: SourceArchitectureEvaluation,
    semantic_conformance: SemanticConformanceEvaluation,
    evaluation: crate::evaluation::SnapshotEvaluation,
    audit: AuditResult,
    finding_governance: FindingGovernanceEvaluation,
    finding_governance_authority_digest: Option<String>,
    profiles: ResolvedProfiles,
}

struct PreparedCertificationStack {
    stack: CertificationSemanticStack,
    preparation: ResidentPreparation,
    work: ResidentWork,
    dependencies: Vec<ProgramDependencyRead>,
}

/// Operational phase costs, excluded from canonical artifacts and evaluation keys.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct EvaluationPhaseMeasurement {
    /// Stable producer phase name; no protocol or queue timing enters semantics.
    pub phase: &'static str,
    /// Monotonic elapsed time for this phase, in nanoseconds.
    pub wall_time_ns: u64,
    /// Whole-process CPU milliseconds; absent when the OS counter is unavailable.
    /// Concurrent work in this process is included; child processes are excluded.
    pub process_cpu_time_ms: Option<u64>,
    /// Whole-process working set/RSS sampled before the phase, not allocation cost.
    pub resident_bytes_before: Option<usize>,
    /// Whole-process working set/RSS sampled after the phase, not a phase peak.
    pub resident_bytes_after: Option<usize>,
    /// Pagefile usage on Windows, virtual address size on Unix, before the phase.
    pub platform_virtual_bytes_before: Option<usize>,
    /// Pagefile usage on Windows, virtual address size on Unix, after the phase.
    pub platform_virtual_bytes_after: Option<usize>,
    /// Counter collection wall time, excluded from the producer phase time.
    pub collector_wall_time_ns: u64,
}

pub(crate) struct EvaluationPhaseRecorder {
    started: Instant,
    cpu_ms: Option<u64>,
    memory: Option<MemoryStats>,
    initial_collection_ns: u64,
    measurements: Vec<EvaluationPhaseMeasurement>,
}

impl EvaluationPhaseRecorder {
    pub(crate) fn new() -> Self {
        let collection_started = Instant::now();
        let memory = memory_stats();
        let cpu_ms = Self::cpu_time();
        Self {
            started: Instant::now(),
            cpu_ms,
            memory,
            initial_collection_ns: nanoseconds(collection_started.elapsed()),
            measurements: Vec::with_capacity(13),
        }
    }

    fn cpu_time() -> Option<u64> {
        ProcessTime::try_now()
            .ok()
            .and_then(|value| u64::try_from(value.as_duration().as_millis()).ok())
    }

    pub(crate) fn record(&mut self, phase: &'static str) {
        let finished = Instant::now();
        let cpu_ms = Self::cpu_time();
        let memory = memory_stats();
        let next_cpu_ms = Self::cpu_time();
        let collector_wall_time_ns = nanoseconds(finished.elapsed())
            .saturating_add(std::mem::take(&mut self.initial_collection_ns));
        self.measurements.push(EvaluationPhaseMeasurement {
            phase,
            wall_time_ns: nanoseconds(finished.duration_since(self.started)),
            process_cpu_time_ms: self
                .cpu_ms
                .zip(cpu_ms)
                .and_then(|(before, after)| after.checked_sub(before)),
            resident_bytes_before: self.memory.map(|value| value.physical_mem),
            resident_bytes_after: memory.map(|value| value.physical_mem),
            platform_virtual_bytes_before: self.memory.map(|value| value.virtual_mem),
            platform_virtual_bytes_after: memory.map(|value| value.virtual_mem),
            collector_wall_time_ns,
        });
        self.cpu_ms = next_cpu_ms;
        self.memory = memory;
        self.started = Instant::now();
    }

    pub(crate) fn finish(self) -> Vec<EvaluationPhaseMeasurement> {
        self.measurements
    }
}

fn nanoseconds(duration: std::time::Duration) -> u64 {
    u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}

fn compile_transient_certification_stack(
    prepared: PreparedAudit,
    measurements: &mut EvaluationPhaseRecorder,
) -> Result<CertificationSemanticStack, AuditError> {
    compile_transient_certification_stack_selected(
        prepared,
        measurements,
        None,
        None,
        &NativeArtifactProjection::default(),
    )
}

fn compile_transient_certification_stack_selected(
    prepared: PreparedAudit,
    measurements: &mut EvaluationPhaseRecorder,
    go_implementation: Option<&ObservedImplementation>,
    go_program: Option<GoProgramSelection<'_>>,
    native: &NativeArtifactProjection,
) -> Result<CertificationSemanticStack, AuditError> {
    compile_certification_stack_from_prepared(
        prepared,
        PreparationRequest::Transient,
        measurements,
        go_implementation,
        go_program,
        native,
    )
    .map(|result| result.stack)
}

#[allow(clippy::too_many_lines)]
fn compile_certification_stack_from_prepared(
    prepared: PreparedAudit,
    preparation: PreparationRequest<'_>,
    measurements: &mut EvaluationPhaseRecorder,
    go_implementation: Option<&ObservedImplementation>,
    go_program: Option<GoProgramSelection<'_>>,
    native: &NativeArtifactProjection,
) -> Result<PreparedCertificationStack, AuditError> {
    let initial_ccg = prepared
        .ccg_compilation
        .graph()
        .ok_or_else(|| AuditError::ContractState("prepared audit did not contain a CCG".into()))?;
    let observation_input = implementation_input(
        &prepared.snapshot,
        &prepared.observed_files,
        &prepared.ownerships,
    )?;
    let rust = observe_rust_implementation(&observation_input)
        .map_err(AuditError::ImplementationObservation)?;
    let observed = merge_implementation_observations(&prepared.snapshot, rust, go_implementation);
    let architecture_realization =
        reconcile_implementation(initial_ccg, &observed, prepared.standard.bundle.edition())
            .map_err(EvaluationError::Finding)
            .map_err(AuditError::Evaluation)?;
    measurements.record("implementation_observation");
    let prepared_models = compile_analysis_models_prepared_from_observed(
        &prepared,
        initial_ccg,
        observation_input,
        &observed,
        preparation,
        measurements,
        go_program,
        native.command_domains.as_ref(),
    )?;
    let models = prepared_models.models;
    let documentation = evaluate_documentation_snapshot_files(
        &prepared.observed_files,
        &prepared.snapshot,
        initial_ccg,
        prepared.standard.bundle.edition(),
    )
    .map_err(AuditError::Documentation)?;
    let contract_coherency = evaluate_contract_coherency(
        prepared.ccg_compilation.clone(),
        &documentation,
        prepared.standard.bundle.edition(),
    )
    .map_err(EvaluationError::Finding)
    .map_err(AuditError::Evaluation)?;
    let ccg = contract_coherency
        .graph()
        .ok_or_else(|| AuditError::ContractState("CCG compilation did not produce a graph".into()))?
        .clone();
    measurements.record("documentation_and_contract_coherency");
    let behavioral_semantics =
        evaluate_behavioral_semantics(&ccg, prepared.standard.bundle.edition())
            .map_err(AuditError::BehavioralSemantics)?;
    let (realized, behavior_contracts) = compile_certification_realization(
        &ccg,
        behavioral_semantics.graph(),
        &models.psm,
        &models,
        &prepared.observed_files,
        prepared.standard.bundle.edition(),
        &prepared.profiles,
    )?;
    measurements.record("behavioral_realization");
    let reference_resolution = snapshot_references(
        &ccg,
        &prepared.observed_files,
        prepared.standard.bundle.edition(),
        &prepared.native_source_ownerships,
    )
    .map_err(AuditError::ReferenceResolution)?;
    measurements.record("reference_resolution");
    let source_architecture =
        compile_source_architecture_from_native(&prepared, &ccg, Some(&models.psm), native)?;
    measurements.record("source_architecture");
    let mut governed = conformance_ownerships(&prepared.ownerships, go_program);
    let command_sources = prepared
        .native_source_ownerships
        .iter()
        .filter(|owner| {
            native.command_binding.is_some() && owner.source_path().strip_suffix(".go").is_some()
        })
        .cloned()
        .collect::<Vec<_>>();
    if !command_sources.is_empty() {
        governed.to_mut().extend_from_slice(&command_sources);
    }
    let semantic_conformance = evaluate_semantic_conformance(
        &ccg,
        &models.psm,
        models.state_effect.model(),
        &architecture_realization,
        &governed,
        prepared.standard.bundle.edition(),
    )
    .map_err(AuditError::SemanticConformance)?;
    measurements.record("semantic_conformance");
    let evaluation_inputs = CompleteEvaluationInputs::new(
        RepositoryEvaluationInputs::new(
            &documentation,
            &contract_coherency,
            &architecture_realization,
            &behavioral_semantics,
            Some(&realized),
            &reference_resolution,
            &source_architecture,
        ),
        ProgramEvaluationInputs::new(
            Some(&models.semantic),
            Some(&models.state_effect),
            Some(&models.information_flow),
            Some(&models.environmental),
            Some(&semantic_conformance),
        ),
    )
    .with_observed_files(&prepared.observed_files)
    .with_rust_test_observations(&prepared.rust_test_observations)
    .with_go_workspace(go_program.map(|go| go.receipt), Some(&models.psm));
    let scope = evaluation_inputs.command_scope(
        native.command_binding.as_deref(),
        &command_sources,
        &models.psm,
        &prepared_models.contracts,
        &prepared_models.state_contracts,
        &behavior_contracts,
    );
    let evaluation_inputs = evaluation_inputs.with_command_binding(scope.as_ref());
    let evaluation = evaluate_certification_rules(
        &prepared.standard.bundle,
        &prepared.snapshot,
        &ccg,
        evaluation_inputs,
        &prepared.profiles,
    )?;
    measurements.record("rule_evaluation");
    let finding_governance = evaluate_finding_governance(
        evaluation.findings(),
        prepared.finding_governance.as_ref(),
        prepared.standard.bundle.id(),
        prepared.standard.bundle.edition(),
    )
    .map_err(AuditError::FindingGovernance)?;
    let finding_governance_authority_digest = prepared
        .finding_governance
        .as_ref()
        .map(FindingGovernanceDocument::to_canonical_json)
        .transpose()
        .map_err(CertificationError::Json)
        .map_err(AuditError::Certification)?
        .map(|source| format!("sha256:{:x}", Sha256::digest(source.as_bytes())));
    measurements.record("finding_governance");
    let architecture_diagnostics =
        derive_architecture_diagnostics(&ccg, &observed, &architecture_realization)
            .map_err(AuditError::ArchitectureDiagnostics)?;
    let unsupported_analysis = certification_unsupported_analysis(
        &architecture_diagnostics,
        &behavioral_semantics,
        &models,
        &realized,
        &source_architecture,
    );
    let audit = result_from_evaluation(
        &prepared,
        &evaluation,
        &architecture_diagnostics,
        unsupported_analysis,
    )?;
    measurements.record("governance_composition");
    let lifecycle_authority = prepared.finding_governance.clone();
    let mut ownerships = prepared.ownerships;
    if go_program.is_some() || native.command_binding.is_some() {
        ownerships.extend(prepared.native_source_ownerships);
    }
    let mut completed = PreparedCertificationStack {
        stack: CertificationSemanticStack {
            ownerships,
            portable_authority: serde_json::json!({
                "$schema": "urn:fortress:derived:v1:portable-authority",
                "schema_version": 1,
                "standard_digest": prepared.standard.bundle.digest(),
                "manifest_utf8": prepared.standard.manifest.source()?,
                "rules": prepared.standard.rules.iter().map(|document| {
                    Ok(serde_json::json!({"path": document.path, "utf8": document.source()?}))
                }).collect::<Result<Vec<_>, AuditError>>()?,
                "profile_catalog_utf8": crate::profile::installed_profiles_source(),
                "assessment_policy_utf8": crate::profile::installed_assessment_policy_source(),
                "control_layout_utf8": crate::control_layout::ControlLayout::standard().authority_source(),
                "finding_governance_utf8": prepared.finding_governance.as_ref().map(FindingGovernanceDocument::to_canonical_json)
                    .transpose().map_err(CertificationError::Json).map_err(AuditError::Certification)?,
                "external_requirements": ccg.requirements().iter().filter_map(|(id,r)|r.external_verification().map(|_|id)).collect::<BTreeSet<_>>(),
                "verification_bindings_utf8": crate::control_layout::ControlLayout::standard().role_path(crate::control_layout::ControlRole::VerificationBindings)
                    .and_then(|path| prepared.observed_files.get(path)).map(|bytes|std::str::from_utf8(bytes))
                    .transpose().map_err(|e| AuditError::ContractState(e.to_string().into()))?,
                "selected_profiles": prepared.profiles.references(),
                "module_profiles": prepared.profiles.module_overrides().iter()
                    .map(|(module, p)| (module, p.references())).collect::<BTreeMap<_, _>>(),
            }),
            observed_files: prepared.observed_files,
            rust_tests: prepared.rust_tests,
            standard: prepared.standard.bundle,
            snapshot: prepared.snapshot,
            ccg,
            intended_bfg: behavioral_semantics.graph().clone(),
            models,
            realized,
            reference_resolution,
            source_architecture,
            semantic_conformance,
            evaluation,
            audit,
            finding_governance,
            finding_governance_authority_digest,
            profiles: prepared.profiles,
        },
        preparation: prepared_models.preparation,
        work: prepared_models.work,
        dependencies: prepared_models.dependencies,
    };
    if let Some(authority) = lifecycle_authority
        .as_ref()
        .filter(|d| d.lifecycle().is_some())
    {
        refresh_lifecycle_governance(&mut completed.stack, authority)?;
    }
    Ok(completed)
}

fn application_from_stack(
    stack: &CertificationSemanticStack,
    projections: &BTreeMap<String, String>,
) -> Result<crate::application::ApplicationAssessment, AuditError> {
    application_from_stack_with_inputs(stack, projections, None)
}

type ApplicationProviderSelection<'a> = (
    &'a crate::provider_inputs::EvidenceInputSet,
    &'a BTreeMap<String, crate::provider::EvidenceEnvelope>,
    &'a mut crate::provider::ProviderAcceptancePolicy,
);

fn application_from_stack_with_inputs(
    stack: &CertificationSemanticStack,
    projections: &BTreeMap<String, String>,
    inputs: Option<ApplicationProviderSelection<'_>>,
) -> Result<crate::application::ApplicationAssessment, AuditError> {
    let authority_preimage = application_authority_preimage(stack)?;
    let binding = crate::declaration::DeclarationBinding {
        subject_ref: certification_source_digest(&stack.observed_files),
        context_ref: stack.models.psm.program_context().digest(),
        authority_ref: format!(
            "sha256:{:x}",
            Sha256::digest(
                crate::declaration::canonical(&authority_preimage)
                    .map_err(|e| AuditError::ContractState(e.to_string().into()))?
            )
        ),
    };
    let layout = crate::control_layout::ControlLayout::standard();
    let artifacts = projections
        .iter()
        .map(|(path, bytes)| {
            let id = layout.artifact_id_for_path(path).ok_or_else(|| {
                AuditError::ContractState("unregistered application proof artifact".into())
            })?;
            Ok(crate::declaration::DeclarationArtifact {
                id: id.into(),
                content_digest: format!("sha256:{:x}", Sha256::digest(bytes.as_bytes())),
                byte_count: bytes.len() as u64,
            })
        })
        .collect::<Result<Vec<_>, AuditError>>()?;
    let rules = stack
        .evaluation
        .rules()
        .iter()
        .map(|execution| crate::application::ApplicationRuleInput {
            detail: execution.detail().into(),
            applicability_reason: execution.applicability_reason().map(str::to_owned),
            rule_id: execution.rule_id().into(),
            applicable: execution.applicable(),
            outcome: match execution.state() {
                crate::evaluation::RuleExecutionState::Passed => {
                    crate::application::ApplicationRuleOutcome::Passed
                }
                crate::evaluation::RuleExecutionState::Failed => {
                    crate::application::ApplicationRuleOutcome::Failed
                }
                crate::evaluation::RuleExecutionState::Unsupported => {
                    crate::application::ApplicationRuleOutcome::Unsupported
                }
                crate::evaluation::RuleExecutionState::NotApplicable => {
                    crate::application::ApplicationRuleOutcome::NotApplicable
                }
            },
            findings: stack
                .evaluation
                .findings()
                .iter()
                .filter(|f| f.rule_id() == execution.rule_id())
                .map(|f| f.finding_id().into())
                .collect(),
        })
        .collect::<Vec<_>>();
    let mut provider_inputs = application_provider_inputs(stack, &binding, inputs)?;
    let flow_rules = flow_application_rules(stack)?;
    let behavior_rules = behavior_application_rules(stack);
    let mut application = crate::application::compose_application_with_semantic_rules(
        stack.snapshot.project_id(),
        binding,
        &stack.profiles,
        stack.semantic_conformance.model(),
        &rules,
        &stack.finding_governance,
        artifacts,
        Some(&mut provider_inputs),
        &flow_rules,
        &behavior_rules,
    )
    .map_err(|e| AuditError::ContractState(e.to_string().into()))?;
    if let Some(replay) = &mut application.portable_replay {
        replay["authority_preimage"] = authority_preimage;
        replay["program_context_utf8"] =
            serde_json::json!(stack.models.psm.program_context().to_canonical_json());
        replay["profile_layout_id"] = serde_json::json!(stack.profiles.layout_id());
        replay["profile_override_modules"] =
            serde_json::json!(stack.profiles.module_overrides().keys().collect::<Vec<_>>());
    }
    Ok(application)
}

fn authored_verification_bindings(
    files: &SourceView,
) -> Result<crate::provider_inputs::VerificationBindings, AuditError> {
    let binding_path = crate::control_layout::VERIFICATION_BINDINGS_PATH;
    if let Some(bytes) = files.get(binding_path) {
        let text = std::str::from_utf8(bytes)
            .map_err(|e| AuditError::ContractState(e.to_string().into()))?;
        crate::provider_inputs::VerificationBindings::from_json_str(text)
    } else {
        crate::provider_inputs::VerificationBindings::compose(vec![])
    }
    .map_err(|e| AuditError::ContractState(e.to_string().into()))
}

fn application_provider_inputs(
    stack: &CertificationSemanticStack,
    binding: &crate::declaration::DeclarationBinding,
    inputs: Option<ApplicationProviderSelection<'_>>,
) -> Result<crate::provider_inputs::ApplicationProviderEvidence, AuditError> {
    let external_required = stack
        .ccg
        .requirements()
        .iter()
        .filter(|(_, requirement)| requirement.external_verification().is_some())
        .map(|(id, _)| id.clone())
        .collect::<BTreeSet<_>>();
    let authored = authored_verification_bindings(&stack.observed_files)?;
    let empty = crate::provider_inputs::EvidenceInputSet::compose(binding.clone(), vec![])
        .map_err(|e| AuditError::ContractState(e.to_string().into()))?;
    let unavailable = BTreeMap::new();
    let mut untrusted = crate::provider::ProviderAcceptancePolicy::default();
    let (selection, available, policy) = inputs.unwrap_or((&empty, &unavailable, &mut untrusted));
    if selection.binding != *binding {
        return Err(AuditError::ContractState(
            "selected evidence has another application binding".into(),
        ));
    }
    crate::provider_inputs::ApplicationProviderEvidence::prepare(
        selection.clone(),
        &external_required,
        &authored,
        available,
        policy,
    )
    .map_err(|e| AuditError::ContractState(e.to_string().into()))
}

fn certification_unsupported_analysis(
    architecture_diagnostics: &crate::architecture_diagnostics::ArchitectureDiagnostics,
    behavioral_semantics: &crate::behavioral_semantics::BehavioralSemanticsEvaluation,
    models: &AnalysisModels,
    realized: &BehavioralRealizationEvaluation,
    source_architecture: &SourceArchitectureEvaluation,
) -> Vec<String> {
    let mut unsupported = architecture_diagnostics.unsupported_analysis().to_vec();
    unsupported.extend(
        behavioral_semantics
            .graph()
            .unsupported_semantics()
            .iter()
            .map(|value| format!("intended_bfg:{value}")),
    );
    unsupported.extend(
        models
            .semantic
            .model()
            .unsupported_semantics()
            .iter()
            .map(|value| format!("semantic_analysis:{value}")),
    );
    unsupported.extend(
        models
            .state_effect
            .model()
            .unsupported_semantics()
            .iter()
            .map(|value| format!("state_effect_analysis:{value}")),
    );
    unsupported.extend(
        models
            .information_flow
            .model()
            .unsupported_semantics()
            .iter()
            .map(|value| format!("information_flow_analysis:{value}")),
    );
    unsupported.extend(
        models
            .environmental
            .model()
            .unsupported_semantics()
            .iter()
            .map(|value| format!("environmental_analysis:{value}")),
    );
    unsupported.extend(
        realized
            .graph()
            .unsupported_semantics()
            .iter()
            .map(|value| format!("behavioral_realization:{value}")),
    );
    unsupported.extend(
        source_architecture
            .model()
            .unsupported_semantics()
            .iter()
            .map(|value| format!("source_architecture:{value}")),
    );
    unsupported.sort();
    unsupported.dedup();
    unsupported
}

fn compile_certification_realization(
    ccg: &ContractCoherencyGraph,
    intended: &IntendedBehavioralFlowGraph,
    psm: &ProgramSemanticModel,
    models: &AnalysisModels,
    observed_files: &BTreeMap<String, Vec<u8>>,
    edition: &str,
    profiles: &ResolvedProfiles,
) -> Result<
    (
        BehavioralRealizationEvaluation,
        crate::behavioral_realization::ResolvedBehaviorRealizationContracts,
    ),
    AuditError,
> {
    let sources = behavior_realization_contract_sources(ccg, observed_files)?;
    let contracts = load_behavior_realization_contracts(
        ccg,
        intended,
        psm,
        models.state_effect.model(),
        models.information_flow.model(),
        models.environmental.model(),
        sources,
    )
    .map_err(AuditError::BehaviorRealizationContracts)?;
    let evaluation = evaluate_behavioral_realization_with_selection(
        ccg,
        intended,
        psm,
        models.semantic.model(),
        models.state_effect.model(),
        models.information_flow.model(),
        models.environmental.model(),
        &contracts,
        edition,
        &selected_behavior_scope(profiles),
    )
    .map_err(AuditError::BehavioralRealization)?;
    Ok((evaluation, contracts))
}

fn evaluate_certification_rules(
    standard: &StandardBundle,
    snapshot: &RepositorySnapshot,
    ccg: &ContractCoherencyGraph,
    inputs: CompleteEvaluationInputs<'_>,
    profiles: &ResolvedProfiles,
) -> Result<crate::evaluation::SnapshotEvaluation, AuditError> {
    evaluate_snapshot_rules(standard, snapshot, ccg, inputs, profiles)
}

#[allow(clippy::too_many_lines)]
fn certification_artifacts(
    stack: &CertificationSemanticStack,
) -> Result<(Vec<ArtifactEvidenceInput>, BTreeMap<String, String>), AuditError> {
    let entries = [
        (
            "ccg",
            "urn:fortress:schema:v2:contract-coherency-graph",
            "_info/contract_coherency_graph.json",
            stack
                .ccg
                .to_canonical_json()
                .map_err(CertificationError::Json)?,
            EvidenceClass::Authority,
            Vec::new(),
            stack
                .ccg
                .unsupported_semantics()
                .iter()
                .map(|value| (*value).to_owned())
                .collect(),
        ),
        (
            "intended_bfg",
            "urn:fortress:schema:v1:behavioral-flow-graph",
            "_info/behavioral_flow_graph.json",
            stack
                .intended_bfg
                .to_canonical_json()
                .map_err(CertificationError::Json)?,
            EvidenceClass::Authority,
            vec!["ccg".to_owned()],
            stack
                .intended_bfg
                .unsupported_semantics()
                .iter()
                .map(|value| (*value).to_owned())
                .collect(),
        ),
        (
            "psm",
            "urn:fortress:schema:v6:program-semantic-model",
            "_info/program_semantic_model.json",
            stack
                .models
                .psm
                .to_canonical_json()
                .map_err(CertificationError::Json)?,
            EvidenceClass::Observation,
            vec!["ccg".to_owned()],
            Vec::new(),
        ),
        (
            "semantic_analysis",
            "urn:fortress:schema:v2:semantic-analysis",
            "_info/semantic_analysis.json",
            stack
                .models
                .semantic
                .model()
                .to_canonical_json()
                .map_err(CertificationError::Json)?,
            EvidenceClass::StaticProof,
            vec!["psm".to_owned()],
            stack
                .models
                .semantic
                .model()
                .unsupported_semantics()
                .to_vec(),
        ),
        (
            "state_effect",
            crate::state_effect_analysis::STATE_EFFECT_ANALYSIS_SCHEMA,
            "_info/state_effect_analysis.json",
            stack
                .models
                .state_effect
                .model()
                .to_canonical_json()
                .map_err(CertificationError::Json)?,
            EvidenceClass::StaticProof,
            vec!["psm".to_owned(), "semantic_analysis".to_owned()],
            stack
                .models
                .state_effect
                .model()
                .unsupported_semantics()
                .to_vec(),
        ),
        (
            "semantic_conformance",
            crate::semantic_conformance::SEMANTIC_CONFORMANCE_SCHEMA,
            "_info/semantic_conformance.json",
            stack
                .semantic_conformance
                .model()
                .to_canonical_json()
                .map_err(CertificationError::Json)?,
            EvidenceClass::StaticProof,
            vec![
                "ccg".to_owned(),
                "psm".to_owned(),
                "state_effect".to_owned(),
            ],
            stack
                .semantic_conformance
                .model()
                .unsupported_semantics()
                .to_vec(),
        ),
        (
            "information_flow",
            crate::information_flow::INFORMATION_FLOW_ANALYSIS_SCHEMA,
            "_info/information_flow_analysis.json",
            stack
                .models
                .information_flow
                .model()
                .to_canonical_json()
                .map_err(CertificationError::Json)?,
            EvidenceClass::StaticProof,
            vec![
                "psm".to_owned(),
                "semantic_analysis".to_owned(),
                "state_effect".to_owned(),
            ],
            stack
                .models
                .information_flow
                .model()
                .unsupported_semantics()
                .to_vec(),
        ),
        (
            "environmental_analysis",
            "urn:fortress:schema:v1:environmental-analysis",
            "_info/environmental_analysis.json",
            stack
                .models
                .environmental
                .model()
                .to_canonical_json()
                .map_err(CertificationError::Json)?,
            EvidenceClass::StaticProof,
            vec![
                "psm".to_owned(),
                "semantic_analysis".to_owned(),
                "state_effect".to_owned(),
                "information_flow".to_owned(),
            ],
            stack
                .models
                .environmental
                .model()
                .unsupported_semantics()
                .to_vec(),
        ),
        (
            "realized_bfg",
            stack.realized.graph().schema(),
            "_info/realized_behavioral_flow_graph.json",
            stack
                .realized
                .graph()
                .to_canonical_json()
                .map_err(CertificationError::Json)?,
            EvidenceClass::StaticProof,
            vec![
                "intended_bfg".to_owned(),
                "psm".to_owned(),
                "semantic_analysis".to_owned(),
                "state_effect".to_owned(),
                "information_flow".to_owned(),
                "environmental_analysis".to_owned(),
            ],
            stack.realized.graph().unsupported_semantics().to_vec(),
        ),
        (
            "reference_resolution",
            "urn:fortress:schema:v1:component-resolution-index",
            "_info/component_resolution_index.json",
            stack
                .reference_resolution
                .index()
                .to_canonical_json()
                .map_err(CertificationError::Json)?,
            EvidenceClass::StaticProof,
            vec!["ccg".to_owned()],
            Vec::new(),
        ),
        (
            "source_artifact_model",
            "urn:fortress:schema:v1:source-artifact-model",
            "_info/source_artifact_model.json",
            stack
                .source_architecture
                .model()
                .to_canonical_json()
                .map_err(CertificationError::Json)?,
            EvidenceClass::StaticProof,
            vec!["ccg".to_owned(), "psm".to_owned()],
            stack
                .source_architecture
                .model()
                .unsupported_semantics()
                .to_vec(),
        ),
    ];
    let mut artifacts = Vec::with_capacity(entries.len());
    let mut projections = BTreeMap::new();
    for (kind, schema, logical_path, canonical, evidence_class, input_refs, unsupported) in entries
    {
        artifacts.push(ArtifactEvidenceInput {
            kind: kind.into(),
            digest: format!("sha256:{:x}", Sha256::digest(canonical.as_bytes())),
            schema: schema.into(),
            current: true,
            input_refs,
            evidence_class,
            unsupported,
        });
        projections.insert(logical_path.into(), canonical);
    }
    Ok((artifacts, projections))
}

type CertificationBehaviorInputs = (
    Vec<GeneratedVerificationInput>,
    Vec<BehavioralProjectionInput>,
    Vec<BehavioralRealizationEvidenceInput>,
);

#[allow(clippy::too_many_lines)]
fn certification_behavior_inputs(
    stack: &CertificationSemanticStack,
) -> Result<CertificationBehaviorInputs, AuditError> {
    use crate::behavioral_realization::FeatureRealizationState;
    let graph = stack.realized.graph();
    let mut generated = Vec::new();
    for obligation in graph.verification_obligations() {
        let feature = &obligation.feature;
        let owner = stack
            .ccg
            .features()
            .get(feature)
            .ok_or_else(|| {
                AuditError::ContractState(
                    format!("unknown verification Feature `{feature}`").into(),
                )
            })?
            .owner();
        let testing_module = testing_module_for_owner(&stack.ccg, owner)?;
        let checkpoints = &obligation.checkpoints;
        let mut targets = checkpoints.clone();
        if checkpoints.len() == 2 {
            targets.push(format!("{}->{}", checkpoints[0], checkpoints[1]));
        }
        targets.sort();
        targets.dedup();
        generated.push(GeneratedVerificationInput {
            id: obligation.id.clone(),
            testing_module,
            kind: GeneratedVerificationKind::Behavioral,
            targets,
        });
    }
    let environment = stack.models.environmental.model();
    let owners = environment
        .operations()
        .iter()
        .map(|op| (op.operation(), op.boundary_module()))
        .collect::<BTreeMap<_, _>>();
    for obligation in environment.failure_test_obligations() {
        let owner = owners.get(obligation.operation()).ok_or_else(|| {
            AuditError::ContractState(
                format!(
                    "unknown environmental operation `{}`",
                    obligation.operation()
                )
                .into(),
            )
        })?;
        generated.push(GeneratedVerificationInput {
            id: obligation.id().into(),
            testing_module: testing_module_for_owner(&stack.ccg, owner)?,
            kind: GeneratedVerificationKind::Environmental,
            targets: vec![obligation.id().into()],
        });
    }
    generated.sort_by(|left, right| left.id.cmp(&right.id));

    let realized_flows = graph
        .flows()
        .iter()
        .map(|f| (f.feature(), f))
        .collect::<BTreeMap<_, _>>();
    let verdicts = graph
        .bounded_analysis()
        .into_iter()
        .flat_map(crate::behavioral_realization::BoundedBehaviorEvaluation::claims)
        .filter_map(|c| Some((c["feature"].as_str()?, c["verdict"].as_str()?)))
        .collect::<BTreeMap<_, _>>();
    let mut projection = Vec::new();
    let mut realizations = Vec::new();
    for intended in stack.intended_bfg.flows() {
        let realized = realized_flows.get(intended.feature()).copied();
        let verdict = verdicts.get(intended.feature()).copied();
        let realized_checkpoints = realized
            .into_iter()
            .flat_map(crate::behavioral_realization::RealizedFeatureFlow::established_checkpoints)
            .map(str::to_owned)
            .collect();
        let realized_edges = realized
            .into_iter()
            .flat_map(|f| f.established_edges(verdict == Some("NO_SUPPORTED_VIOLATION")))
            .map(|(a, b)| (a.to_owned(), b.to_owned()))
            .collect();
        let contradicted = verdict == Some("SUPPORTED_VIOLATION")
            || realized.is_some_and(|f| f.state() == FeatureRealizationState::RealizedContradicted);
        if let Some(flow) = realized {
            realizations.push(BehavioralRealizationEvidenceInput {
                feature: intended.feature().to_owned(),
                coherent: !contradicted
                    && flow.state() == FeatureRealizationState::RealizedCoherent,
                evidence_ref: String::new(),
            });
        }
        projection.push(BehavioralProjectionInput {
            feature: intended.feature().to_owned(),
            checkpoints: intended
                .nodes()
                .iter()
                .map(|node| node.checkpoint().to_owned())
                .collect(),
            intended_edges: intended
                .edges()
                .iter()
                .map(|edge| (edge.source().to_owned(), edge.target().to_owned()))
                .collect(),
            realized_checkpoints,
            realized_edges,
            contradicted,
        });
    }
    Ok((generated, projection, realizations))
}

#[derive(Deserialize)]
struct VerificationBindingDocument {
    bindings: Vec<VerificationBindingRecord>,
}

#[derive(Deserialize)]
struct VerificationBindingRecord {
    obligation: String,
    tests: Vec<String>,
}

/// Derives generated-verification bindings from the exact Tests in this CCG.
///
/// The CCG must have been compiled from source-bound language-specific Test
/// facts. An absent Test observation never becomes an empty successful map.
///
/// # Errors
/// Refuses unknown Test IDs, wrong Testing Module ownership and invalid files.
pub fn certification_verification_bindings(
    ccg: &ContractCoherencyGraph,
    files: &BTreeMap<String, Vec<u8>>,
) -> Result<Vec<VerificationBinding>, AuditError> {
    let observed_tests = ccg.observed_tests().ok_or_else(|| {
        AuditError::ContractState("CCG lacks source-observed Tests for certification".into())
    })?;
    let mut bindings = Vec::new();
    for (path, bytes) in files.iter().filter(|(path, _)| {
        path.as_str() == "_data/verification_bindings.json"
            || path.ends_with("/_data/verification_bindings.json")
    }) {
        let testing_module = owner_for_path(ccg, path)?;
        let testing_path = ccg
            .modules()
            .get(&testing_module)
            .map(super::contract_coherency::ResolvedModule::path)
            .ok_or_else(|| {
                AuditError::ContractState(
                    format!("unknown binding owner `{testing_module}`").into(),
                )
            })?;
        if testing_path != "testing" && !testing_path.ends_with("/testing") {
            return Err(AuditError::ContractState(
                format!("verification binding `{path}` is not owned by a canonical Testing Module")
                    .into(),
            ));
        }
        crate::wire::reject_duplicate_json_keys_bytes(bytes)
            .map_err(CertificationError::Json)
            .map_err(AuditError::Certification)?;
        let document: VerificationBindingDocument = serde_json::from_slice(bytes)
            .map_err(CertificationError::Json)
            .map_err(AuditError::Certification)?;
        for record in document.bindings {
            for test in &record.tests {
                let fact = observed_tests
                    .iter()
                    .find(|fact| fact.id() == test)
                    .ok_or_else(|| {
                        AuditError::ContractState(
                            format!(
                                "verification binding `{}` references unknown Test `{test}`",
                                record.obligation
                            )
                            .into(),
                        )
                    })?;
                let test_owner = ccg.testing_module_for_source(fact.path()).ok_or_else(|| {
                    AuditError::ContractState(
                        format!("verification Test `{test}` has no selected Testing Module").into(),
                    )
                })?;
                if test_owner != testing_module {
                    return Err(AuditError::ContractState(
                        format!("verification binding `{}` Test `{test}` belongs to `{test_owner}`, not `{testing_module}`", record.obligation).into(),
                    ));
                }
            }
            bindings.push(VerificationBinding {
                testing_module: testing_module.clone(),
                obligation: record.obligation,
                tests: record.tests,
            });
        }
    }
    bindings.sort_by(|left, right| left.obligation.cmp(&right.obligation));
    Ok(bindings)
}

fn certification_trusted_assertions(
    stack: &CertificationSemanticStack,
) -> Result<Vec<crate::certification::TrustedAssertionInput>, AuditError> {
    let information = serde_json::to_value(
        stack
            .models
            .information_flow
            .model()
            .trusted_transition_diagnostics(),
    )
    .map_err(CertificationError::Json)
    .map_err(AuditError::Certification)?;
    let mut assertions = information
        .as_array()
        .into_iter()
        .flatten()
        .enumerate()
        .map(
            |(index, value)| crate::certification::TrustedAssertionInput {
                subject: value["symbol"]
                    .as_str()
                    .map_or_else(|| format!("trusted-transition-{index}"), str::to_owned),
                kind: value["kind"]
                    .as_str()
                    .unwrap_or("trusted_information_transition")
                    .to_owned(),
                provenance: value["provenance"]
                    .as_str()
                    .unwrap_or("distributed Function Contract")
                    .to_owned(),
            },
        )
        .collect::<Vec<_>>();
    let environmental = serde_json::to_value(stack.models.environmental.model().operations())
        .map_err(CertificationError::Json)
        .map_err(AuditError::Certification)?;
    for operation in environmental.as_array().into_iter().flatten() {
        if operation["atomicity"] == "ATOMIC" {
            assertions.push(crate::certification::TrustedAssertionInput {
                subject: required_string(operation, "id")?,
                kind: "external_atomicity".into(),
                provenance: operation["contract_provenance"]
                    .as_str()
                    .unwrap_or("distributed Environment Contract")
                    .into(),
            });
        }
    }
    for summary in stack.models.state_effect.model().summaries() {
        for evidence in summary.operation_summaries() {
            let outcome = evidence.outcome();
            if !outcome.is_sufficient() || outcome.assumption_refs.is_empty() {
                continue;
            }
            assertions.push(crate::certification::TrustedAssertionInput {
                subject: evidence.operation_site_id().into(),
                kind: "effect_summary_assumption".into(),
                provenance: serde_json::to_string(&serde_json::json!({
                    "catalog_digest": outcome.catalog_digest,
                    "summary_id": outcome.selected_summary_id,
                    "assumption_refs": outcome.assumption_refs,
                    "context_observation_refs": evidence.observation_refs(),
                }))
                .map_err(CertificationError::Json)
                .map_err(AuditError::Certification)?,
            });
        }
    }
    assertions.sort_by(|left, right| left.subject.cmp(&right.subject));
    Ok(assertions)
}

fn owner_for_path(ccg: &ContractCoherencyGraph, path: &str) -> Result<String, AuditError> {
    ccg.module_paths()
        .iter()
        .filter(|(_, module_path)| {
            module_path.is_empty() || path.starts_with(&format!("{module_path}/"))
        })
        .max_by_key(|(_, module_path)| module_path.len())
        .map(|(id, _)| id.clone())
        .ok_or_else(|| AuditError::ContractState(format!("no Module owns `{path}`").into()))
}

fn testing_module_for_owner(
    ccg: &ContractCoherencyGraph,
    owner: &str,
) -> Result<String, AuditError> {
    let owner_path = ccg
        .module_paths()
        .get(owner)
        .ok_or_else(|| AuditError::ContractState(format!("unknown Module `{owner}`").into()))?;
    let expected = if owner_path.is_empty() {
        "testing".to_owned()
    } else {
        format!("{owner_path}/testing")
    };
    ccg.module_paths()
        .iter()
        .find(|(_, path)| **path == expected)
        .map(|(id, _)| id.clone())
        .ok_or_else(|| {
            AuditError::ContractState(
                format!(
                    "Module `{owner}` has no canonical Testing child for certification binding"
                )
                .into(),
            )
        })
}

fn required_string(value: &Value, field: &str) -> Result<String, AuditError> {
    value[field].as_str().map(str::to_owned).ok_or_else(|| {
        AuditError::ContractState(
            format!("certification semantic input lacks string `{field}`").into(),
        )
    })
}

struct AnalysisModels {
    psm: ProgramSemanticModel,
    semantic: SemanticAnalysisEvaluation,
    state_effect: StateEffectAnalysisEvaluation,
    information_flow: InformationFlowEvaluation,
    environmental: EnvironmentalAnalysisEvaluation,
}

/// Finished immutable repository evaluation, separate from coordinator caches.
#[derive(Debug)]
pub(crate) struct ResidentEvaluation {
    go_test_facts: Vec<CcgObservedTestFact>,
    pub(crate) comparison_state: crate::state_governance::ComparisonState,
    pub(crate) source_view: SourceView,
    pub(crate) source_manifest: SourceManifest,
    pub(crate) evaluation_key: EvaluationKey,
    pub(crate) affected_snapshot: AffectedSnapshot,
    pub(crate) psm: Arc<ProgramSemanticModel>,
    pub(crate) semantic: Arc<SemanticAnalysisEvaluation>,
    pub(crate) state_effect: Arc<StateEffectAnalysisEvaluation>,
    pub(crate) canonical_artifacts: BTreeMap<String, String>,
    pub(crate) audit: AuditResult,
    pub(crate) dependencies: Vec<ProgramDependencyRead>,
    pub(crate) execution_evidence_present: bool,
}

/// Coordinator-only owner preparation; syntax trees never enter reader handles.
#[derive(Debug)]
pub(crate) struct ResidentPreparation {
    program: Option<ProgramSemanticPreparation>,
    semantic: Option<SemanticAnalysisPreparation>,
    state_effect: Option<StateEffectPreparation>,
    accounted_bytes_by_owner: [usize; 3],
}

impl ResidentPreparation {
    pub(crate) const fn has_program_preparation(&self) -> bool {
        self.program.is_some()
    }

    pub(crate) fn accounted_resident_bytes(&self) -> usize {
        self.accounted_bytes_by_owner
            .iter()
            .copied()
            .fold(0, usize::saturating_add)
    }

    pub(crate) const fn accounted_bytes_by_owner(&self) -> [usize; 3] {
        self.accounted_bytes_by_owner
    }

    pub(crate) fn cached_unit_cardinality(&self) -> usize {
        self.unit_cardinality_by_owner()
            .into_iter()
            .fold(0, usize::saturating_add)
    }

    fn unit_cardinality_by_owner(&self) -> [usize; 3] {
        [
            self.program.as_ref().map_or(0, |program| {
                program
                    .retained_parse_files()
                    .saturating_mul(2)
                    .saturating_add(program.retained_bodies().saturating_mul(2))
                    .saturating_add(program.retained_components())
            }),
            self.semantic
                .as_ref()
                .map_or(0, SemanticAnalysisPreparation::cached_round_cardinality),
            self.state_effect
                .as_ref()
                .map_or(0, StateEffectPreparation::cached_round_cardinality),
        ]
    }

    pub(crate) const fn complete_owner_preparation(&self) -> bool {
        self.program.is_some() && self.semantic.is_some() && self.state_effect.is_some()
    }

    pub(crate) fn retain_within_limits(&mut self, max_bytes: usize, max_units: usize) -> [bool; 3] {
        let mut evicted = [false; 3];
        while self.accounted_resident_bytes() > max_bytes
            || self.cached_unit_cardinality() > max_units
        {
            let units = self.unit_cardinality_by_owner();
            let owner = (0..3)
                .filter(|index| !evicted[*index])
                .max_by_key(|index| {
                    if self.cached_unit_cardinality() > max_units {
                        (units[*index], self.accounted_bytes_by_owner[*index])
                    } else {
                        (self.accounted_bytes_by_owner[*index], units[*index])
                    }
                })
                .expect("nonempty preparation exceeding its limits");
            match owner {
                0 => {
                    self.program = None;
                }
                1 => {
                    self.semantic = None;
                }
                2 => {
                    self.state_effect = None;
                }
                _ => unreachable!("fixed owner inventory"),
            }
            // The allocation has been dropped, not discounted. Retained owners
            // keep their complete original charges and their own proof checks.
            self.accounted_bytes_by_owner[owner] = 0;
            evicted[owner] = true;
        }
        evicted
    }
}

/// Actual owner work and conservative reconstruction reasons for one request.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct ResidentWork {
    pub(crate) program: ProgramSemanticWork,
    pub(crate) semantic: SemanticPreparationWork,
    pub(crate) state_effect: StateEffectPreparationWork,
    pub(crate) program_fallback: Option<ProgramPreparationFallback>,
    pub(crate) phase_measurements: Vec<EvaluationPhaseMeasurement>,
}

impl ResidentWork {
    pub(crate) fn full_reevaluation_required(&self) -> bool {
        self.program_fallback.is_some()
            || self.semantic.full_reevaluation_required
            || self.state_effect.full_reevaluation_required
    }

    pub(crate) fn fallback_reasons(&self) -> Vec<String> {
        self.program_fallback
            .iter()
            .map(|reason| format!("program:{}", reason.reason()))
            .chain(
                self.semantic
                    .fallback_reasons
                    .iter()
                    .map(|reason| format!("semantic:{reason}")),
            )
            .chain(
                self.state_effect
                    .fallback_reasons
                    .iter()
                    .map(|reason| format!("state_effect:{reason}")),
            )
            .collect()
    }
}

/// Evaluates a private immutable view without discovery or filesystem writes.
pub(crate) fn prepare_resident_view(
    go: Option<(&crate::go_observation::GoOverlayHost, bool)>,
    root: &Path,
    view: SourceView,
    previous: Option<&ResidentPreparation>,
    suite_execution: Option<&RustSuiteExecution>,
) -> Result<(ResidentEvaluation, ResidentPreparation, ResidentWork), AuditError> {
    let mut measurements = EvaluationPhaseRecorder::new();
    let original = go.map(|_| view.clone());
    let (analysis, tests) = prepare_candidate_analysis(view, go)?;
    if let Some(original) = original
        && (analysis.project_state != ProjectGovernanceState::Declared
            || analysis.observed_files != original
            || !analysis.ownership_diagnostics.is_empty()
            || suite_execution.is_some())
    {
        return Err(AuditError::InputMismatch(
            "Go overlays require an exact declared source view and static evaluation".into(),
        ));
    }
    measurements.record("source_preparation");
    prepare_resident_analysis(
        go,
        tests,
        root,
        analysis,
        previous,
        suite_execution,
        measurements,
    )
}

fn prepare_resident_analysis(
    go: Option<(&crate::go_observation::GoOverlayHost, bool)>,
    tests: CandidateTests,
    root: &Path,
    analysis: PreparedAnalysis,
    previous: Option<&ResidentPreparation>,
    suite_execution: Option<&RustSuiteExecution>,
    mut measurements: EvaluationPhaseRecorder,
) -> Result<(ResidentEvaluation, ResidentPreparation, ResidentWork), AuditError> {
    fn finished_is_send_sync<T: Send + Sync>() {}
    finished_is_send_sync::<ResidentEvaluation>();
    let audit_inputs = prepare_audit_from_analysis(root, analysis.clone())?;
    measurements.record("audit_inputs");
    let PreparedCertificationStack {
        stack,
        preparation,
        mut work,
        dependencies,
    } = compile_candidate_stack(
        audit_inputs,
        &analysis,
        PreparationRequest::Resident(previous),
        &mut measurements,
        go,
        &tests,
    )?;
    let evaluation_key = prepared_evaluation_key(&analysis, &stack.models.psm)?;
    let affected_snapshot = build_affected_snapshot(
        &analysis,
        &stack.models.psm,
        &stack.models.state_effect,
        Some(&stack.semantic_conformance),
    )?;
    measurements.record("dependency_snapshot");
    let canonical_artifacts = if let Some(execution) = suite_execution {
        let bundle = certification_bundle_from_stack(&stack, execution.clone(), None)?;
        let mut projections = bundle.projections;
        for (path, canonical) in [
            (
                "_info/evidence_graph.json",
                bundle.products.evidence_graph.to_json_pretty(),
            ),
            (
                "_info/certification.json",
                bundle.products.certification.to_json_pretty(),
            ),
            (
                "_info/verified_behavioral_flow_graph.json",
                bundle.products.verified_bfg.to_json_pretty(),
            ),
        ] {
            projections.insert(path.into(), canonical.map_err(CertificationError::Json)?);
        }
        projections
    } else {
        certification_artifacts(&stack)?.1
    };
    measurements.record("canonical_serialization");
    let comparison_state = lifecycle_comparison(&stack, &stack.ownerships)?;
    measurements.record("comparison_state");
    work.phase_measurements = measurements.measurements;
    let AnalysisModels {
        psm,
        semantic,
        state_effect,
        ..
    } = stack.models;
    Ok((
        ResidentEvaluation {
            go_test_facts: tests.facts,
            comparison_state,
            source_view: stack.observed_files,
            source_manifest: analysis.source_manifest,
            evaluation_key,
            affected_snapshot,
            psm: Arc::new(psm),
            semantic: Arc::new(semantic),
            state_effect: Arc::new(state_effect),
            canonical_artifacts,
            audit: stack.audit,
            dependencies,
            execution_evidence_present: suite_execution.is_some(),
        },
        preparation,
        work,
    ))
}

#[derive(Clone, Copy)]
enum PreparationRequest<'a> {
    Transient,
    Resident(Option<&'a ResidentPreparation>),
}

struct PreparedAnalysisModels {
    contracts: ResolvedFunctionContracts,
    state_contracts: crate::state_effect_analysis::ResolvedStateContracts,
    models: AnalysisModels,
    preparation: ResidentPreparation,
    work: ResidentWork,
    dependencies: Vec<ProgramDependencyRead>,
}

fn compile_analysis_models(
    prepared: &PreparedAudit,
    ccg: &ContractCoherencyGraph,
) -> Result<AnalysisModels, AuditError> {
    let observation_input = implementation_input(
        &prepared.snapshot,
        &prepared.observed_files,
        &prepared.ownerships,
    )?;
    let observed = observe_rust_implementation(&observation_input)
        .map_err(AuditError::ImplementationObservation)?;
    compile_analysis_models_from_observed(prepared, ccg, observation_input, &observed, None)
}

fn compile_analysis_models_from_observed(
    prepared: &PreparedAudit,
    ccg: &ContractCoherencyGraph,
    observation_input: ImplementationObservationInput,
    observed: &ObservedImplementation,
    go_program: Option<GoProgramSelection<'_>>,
) -> Result<AnalysisModels, AuditError> {
    let mut measurements = EvaluationPhaseRecorder::new();
    compile_analysis_models_prepared_from_observed(
        prepared,
        ccg,
        observation_input,
        observed,
        PreparationRequest::Transient,
        &mut measurements,
        go_program,
        None,
    )
    .map(|result| result.models)
}

#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
fn compile_analysis_models_prepared_from_observed(
    prepared: &PreparedAudit,
    ccg: &ContractCoherencyGraph,
    observation_input: ImplementationObservationInput,
    observed: &ObservedImplementation,
    preparation: PreparationRequest<'_>,
    measurements: &mut EvaluationPhaseRecorder,
    go_program: Option<GoProgramSelection<'_>>,
    domains: Option<&crate::program_semantics::native_graph::NativePointerObservations>,
) -> Result<PreparedAnalysisModels, AuditError> {
    if domains.is_some()
        && (go_program.is_some() || matches!(preparation, PreparationRequest::Resident(_)))
    {
        return Err(AuditError::InputMismatch(
            "incompatible command observation context".into(),
        ));
    }
    let input = program_input_from_observed(prepared, ccg, observation_input, observed);
    let (psm, program_preparation, program_work, program_fallback, dependencies) = match preparation
    {
        PreparationRequest::Transient => (
            compile_program_semantic_model(&input).map_err(AuditError::ProgramSemantics)?,
            None,
            ProgramSemanticWork::default(),
            None,
            Vec::new(),
        ),
        PreparationRequest::Resident(previous) => {
            let result = prepare_program_semantics(
                &input,
                previous.and_then(|value| value.program.as_ref()),
            )
            .map_err(AuditError::ProgramSemantics)?;
            (
                result.model,
                Some(result.preparation),
                result.work,
                result.fallback,
                result.dependencies,
            )
        }
    };
    let psm = if let Some(go) = go_program {
        psm.with_go_workspace_graph_and_tests(
            go.receipt,
            go.tests,
            go.ownerships,
            input.observed_module_dependencies(),
        )
        .map_err(AuditError::ProgramSemantics)?
    } else {
        psm
    };
    measurements.record("program_semantics");
    let sources = function_contract_sources(ccg, &prepared.observed_files)?;
    let mut contracts: ResolvedFunctionContracts =
        load_function_contracts(&psm, sources).map_err(AuditError::FunctionContracts)?;
    bind_native_returns(ccg, &prepared.observed_files, &psm, &mut contracts)?;
    measurements.record("function_contracts");
    let (semantic, semantic_preparation, semantic_work) = match preparation {
        PreparationRequest::Transient => (
            crate::semantic_analysis::analyze_with_command_domains(
                &psm,
                &contracts,
                prepared.standard.bundle.edition(),
                domains,
            )
            .map_err(AuditError::SemanticAnalysis)?,
            None,
            SemanticPreparationWork::default(),
        ),
        PreparationRequest::Resident(previous) => {
            let (model, retained, work) = analyze_program_domains_prepared(
                &psm,
                &contracts,
                prepared.standard.bundle.edition(),
                previous.and_then(|value| value.semantic.as_ref()),
            )
            .map_err(AuditError::SemanticAnalysis)?;
            (model, Some(retained), work)
        }
    };
    measurements.record("semantic_domains");
    let state_sources = state_contract_sources(ccg, &prepared.observed_files)?;
    let state_contracts =
        load_state_contracts(&psm, state_sources).map_err(AuditError::StateContracts)?;
    let summary_catalog = operation_summary_catalog(&prepared.observed_files)?;
    let (state_effect, state_preparation, state_work) = match preparation {
        PreparationRequest::Transient => (
            analyze_state_effects_with_summaries(
                &psm,
                &semantic,
                &state_contracts,
                &contracts,
                prepared.standard.bundle.edition(),
                &summary_catalog,
                &BTreeMap::new(),
            )
            .map_err(AuditError::StateEffectAnalysis)?,
            None,
            StateEffectPreparationWork::default(),
        ),
        PreparationRequest::Resident(previous) => {
            let (model, retained, work) = analyze_state_effects_with_summaries_prepared(
                &psm,
                &semantic,
                &state_contracts,
                &contracts,
                prepared.standard.bundle.edition(),
                &summary_catalog,
                &BTreeMap::new(),
                previous.and_then(|value| value.state_effect.as_ref()),
            )
            .map_err(AuditError::StateEffectAnalysis)?;
            (model, Some(retained), work)
        }
    };
    measurements.record("state_effects");
    let (policy, information_flow) = analyze_prepared_flow(
        &prepared.observed_files,
        &prepared.profiles,
        prepared.standard.bundle.edition(),
        &psm,
        &semantic,
        &state_effect,
        &contracts,
    )?;
    measurements.record("information_flow");
    let environment_sources = environment_contract_sources(ccg, &prepared.observed_files)?;
    let environment_contracts =
        load_environment_contracts(&psm, &state_contracts, &policy, environment_sources)
            .map_err(AuditError::EnvironmentContracts)?;
    let environmental = analyze_environmental_semantics(
        &psm,
        &semantic,
        &state_effect,
        &information_flow,
        &environment_contracts,
        &contracts,
        prepared.standard.bundle.edition(),
    )
    .map_err(AuditError::EnvironmentalAnalysis)?;
    measurements.record("environmental_semantics");
    // Immutable preparation is charged once through the unchanged owner methods.
    // Rechecking retention must not serialize all retained facts again.
    let accounted_bytes_by_owner = [
        program_preparation
            .as_ref()
            .map_or(0, ProgramSemanticPreparation::accounted_resident_bytes),
        semantic_preparation
            .as_ref()
            .map_or(0, SemanticAnalysisPreparation::accounted_resident_bytes),
        state_preparation
            .as_ref()
            .map_or(0, StateEffectPreparation::accounted_resident_bytes),
    ];
    measurements.record("preparation_accounting");
    Ok(PreparedAnalysisModels {
        contracts,
        state_contracts,
        models: AnalysisModels {
            psm,
            semantic,
            state_effect,
            information_flow,
            environmental,
        },
        preparation: ResidentPreparation {
            program: program_preparation,
            semantic: semantic_preparation,
            state_effect: state_preparation,
            accounted_bytes_by_owner,
        },
        work: ResidentWork {
            program: program_work,
            semantic: semantic_work,
            state_effect: state_work,
            program_fallback,
            phase_measurements: Vec::new(),
        },
        dependencies,
    })
}

fn behavior_realization_contract_sources(
    ccg: &ContractCoherencyGraph,
    files: &BTreeMap<String, Vec<u8>>,
) -> Result<Vec<BehaviorRealizationContractSource>, AuditError> {
    distributed_contract_sources(
        ccg,
        files,
        "behavior_realization_contracts.json",
        BehaviorRealizationContractSource::new,
    )
}

fn environment_contract_sources(
    ccg: &ContractCoherencyGraph,
    files: &BTreeMap<String, Vec<u8>>,
) -> Result<Vec<EnvironmentContractSource>, AuditError> {
    distributed_contract_sources(
        ccg,
        files,
        "environment_contracts.json",
        EnvironmentContractSource::new,
    )
}

fn information_flow_policy_sources(
    files: &BTreeMap<String, Vec<u8>>,
) -> Result<Vec<InformationFlowPolicySource>, AuditError> {
    let layout = crate::control_layout::ControlLayout::standard();
    let policy_path = layout
        .role_path(crate::control_layout::ControlRole::GlobalInformationFlowPolicy)
        .ok_or_else(|| {
            AuditError::ContractState(
                "global information-flow policy role is not registered".into(),
            )
        })?;
    files
        .iter()
        .filter(|(path, _)| path.as_str() == policy_path)
        .map(|(path, bytes)| {
            let source =
                std::str::from_utf8(bytes).map_err(|_| AuditError::NonUtf8(path.clone().into()))?;
            Ok(InformationFlowPolicySource::new(path, source))
        })
        .collect()
}

fn bind_native_returns(
    ccg: &ContractCoherencyGraph,
    files: &BTreeMap<String, Vec<u8>>,
    psm: &ProgramSemanticModel,
    contracts: &mut ResolvedFunctionContracts,
) -> Result<(), AuditError> {
    if psm
        .native_graphs()
        .is_some_and(|graphs| graphs.iter().any(|graph| graph.language == "go"))
    {
        let mut sources = distributed_contract_sources(
            ccg,
            files,
            "native_function_contracts.json",
            FunctionContractSource::new,
        )?;
        sources.retain(|source| {
            source
                .path()
                .ends_with("/data/native_function_contracts.json")
        });
        contracts
            .bind_native_returns(psm, sources)
            .map_err(AuditError::FunctionContracts)?;
    }
    Ok(())
}

fn function_contract_sources(
    ccg: &ContractCoherencyGraph,
    files: &BTreeMap<String, Vec<u8>>,
) -> Result<Vec<FunctionContractSource>, AuditError> {
    distributed_contract_sources(
        ccg,
        files,
        "function_contracts.json",
        FunctionContractSource::new,
    )
}

fn state_contract_sources(
    ccg: &ContractCoherencyGraph,
    files: &BTreeMap<String, Vec<u8>>,
) -> Result<Vec<StateContractSource>, AuditError> {
    distributed_contract_sources(ccg, files, "state_contracts.json", StateContractSource::new)
}

fn distributed_contract_sources<T>(
    ccg: &ContractCoherencyGraph,
    files: &BTreeMap<String, Vec<u8>>,
    file_name: &str,
    source: impl Fn(String, String, String) -> T,
) -> Result<Vec<T>, AuditError> {
    ccg.governance_territories()
        .discover(files.keys().map(String::as_str), file_name)
        .map_err(|error| AuditError::ContractState(error.to_string().into()))?
        .into_iter()
        .map(|ownership| {
            let bytes = files.get(ownership.path()).ok_or_else(|| {
                AuditError::ContractState(
                    format!("distributed contract `{}` disappeared", ownership.path()).into(),
                )
            })?;
            let contents = std::str::from_utf8(bytes)
                .map_err(|_| AuditError::NonUtf8(ownership.path().into()))?;
            Ok(source(
                ownership.module().into(),
                ownership.path().into(),
                contents.into(),
            ))
        })
        .collect()
}

#[allow(clippy::too_many_lines)]
fn audit_repository_with_models(
    root: &Path,
    include_implementation_observation: bool,
) -> Result<
    (
        AuditResult,
        ContractCoherencyGraph,
        IntendedBehavioralFlowGraph,
    ),
    AuditError,
> {
    let prepared = prepare_audit(root)?;
    audit_repository_with_prepared(root, &prepared, include_implementation_observation)
}

#[allow(clippy::too_many_lines)]
fn audit_repository_with_prepared(
    root: &Path,
    prepared: &PreparedAudit,
    include_implementation_observation: bool,
) -> Result<
    (
        AuditResult,
        ContractCoherencyGraph,
        IntendedBehavioralFlowGraph,
    ),
    AuditError,
> {
    audit_repository_with_prepared_selected(
        root,
        prepared,
        include_implementation_observation,
        false,
        None,
        None,
        &NativeArtifactProjection::default(),
    )
}

#[allow(clippy::too_many_lines)]
fn audit_repository_with_prepared_selected(
    root: &Path,
    prepared: &PreparedAudit,
    include_implementation_observation: bool,
    go_selected: bool,
    go_implementation: Option<&ObservedImplementation>,
    go_program: Option<GoProgramSelection<'_>>,
    native: &NativeArtifactProjection,
) -> Result<
    (
        AuditResult,
        ContractCoherencyGraph,
        IntendedBehavioralFlowGraph,
    ),
    AuditError,
> {
    if prepared
        .finding_governance
        .as_ref()
        .is_some_and(|d| d.lifecycle().is_some())
    {
        let mut measurements = EvaluationPhaseRecorder::new();
        let stack = compile_transient_certification_stack_selected(
            prepared.clone(),
            &mut measurements,
            if go_selected { go_implementation } else { None },
            if go_selected { go_program } else { None },
            native,
        )?;
        return Ok((stack.audit, stack.ccg, stack.intended_bfg));
    }
    let standard = &prepared.standard.bundle;
    let ccg = prepared
        .ccg_compilation
        .graph()
        .ok_or_else(|| AuditError::ContractState("prepared audit did not contain a CCG".into()))?;
    let (observed_implementation, architecture_realization) = reconcile_repository_implementation(
        &prepared.snapshot,
        ccg,
        &prepared.observed_files,
        &prepared.ownerships,
        standard.edition(),
        include_implementation_observation,
        go_implementation,
    )?;
    let analysis_models = if include_implementation_observation {
        let observation_input = implementation_input(
            &prepared.snapshot,
            &prepared.observed_files,
            &prepared.ownerships,
        )?;
        Some(compile_analysis_models_from_observed(
            prepared,
            ccg,
            observation_input,
            &observed_implementation,
            go_program,
        )?)
    } else {
        None
    };
    let documentation =
        evaluate_repository_documentation(root, &prepared.snapshot, ccg, standard.edition())
            .map_err(AuditError::Documentation)?;
    let contract_coherency = evaluate_contract_coherency(
        prepared.ccg_compilation.clone(),
        &documentation,
        standard.edition(),
    )
    .map_err(EvaluationError::Finding)
    .map_err(AuditError::Evaluation)?;
    let ccg = contract_coherency.graph().ok_or_else(|| {
        AuditError::ContractState("CCG compilation did not produce a graph".into())
    })?;
    let behavioral_semantics = evaluate_behavioral_semantics(ccg, standard.edition())
        .map_err(AuditError::BehavioralSemantics)?;
    let reference_resolution = snapshot_references(
        ccg,
        &prepared.observed_files,
        standard.edition(),
        &prepared.native_source_ownerships,
    )
    .map_err(AuditError::ReferenceResolution)?;
    let source_architecture = compile_source_architecture_from_native(
        prepared,
        ccg,
        analysis_models.as_ref().map(|models| &models.psm),
        native,
    )?;
    let behavioral_realization: Option<BehavioralRealizationEvaluation> =
        if let Some(models) = &analysis_models {
            let sources = behavior_realization_contract_sources(ccg, &prepared.observed_files)?;
            let contracts = load_behavior_realization_contracts(
                ccg,
                behavioral_semantics.graph(),
                &models.psm,
                models.state_effect.model(),
                models.information_flow.model(),
                models.environmental.model(),
                sources,
            )
            .map_err(AuditError::BehaviorRealizationContracts)?;
            Some(
                evaluate_behavioral_realization_with_selection(
                    ccg,
                    behavioral_semantics.graph(),
                    &models.psm,
                    models.semantic.model(),
                    models.state_effect.model(),
                    models.information_flow.model(),
                    models.environmental.model(),
                    &contracts,
                    standard.edition(),
                    &selected_behavior_scope(&prepared.profiles),
                )
                .map_err(AuditError::BehavioralRealization)?,
            )
        } else {
            None
        };
    let architecture_diagnostics =
        derive_architecture_diagnostics(ccg, &observed_implementation, &architecture_realization)
            .map_err(AuditError::ArchitectureDiagnostics)?;
    let analyses = analysis_models.as_ref();
    let semantic_conformance = analyses
        .map(|models| {
            evaluate_semantic_conformance(
                ccg,
                &models.psm,
                models.state_effect.model(),
                &architecture_realization,
                &conformance_ownerships(&prepared.ownerships, go_program),
                standard.edition(),
            )
        })
        .transpose()
        .map_err(AuditError::SemanticConformance)?;
    let evaluation_inputs = CompleteEvaluationInputs::new(
        RepositoryEvaluationInputs::new(
            &documentation,
            &contract_coherency,
            &architecture_realization,
            &behavioral_semantics,
            behavioral_realization.as_ref(),
            &reference_resolution,
            &source_architecture,
        ),
        ProgramEvaluationInputs::new(
            analyses.map(|models| &models.semantic),
            analyses.map(|models| &models.state_effect),
            analyses.map(|models| &models.information_flow),
            analyses.map(|models| &models.environmental),
            semantic_conformance.as_ref(),
        ),
    )
    .with_observed_files(&prepared.observed_files)
    .with_rust_test_observations(&prepared.rust_test_observations)
    .with_go_workspace(
        go_program.map(|go| go.receipt),
        analyses.map(|models| &models.psm),
    );
    let evaluation = evaluate_snapshot_rules(
        standard,
        &prepared.snapshot,
        ccg,
        evaluation_inputs,
        &prepared.profiles,
    )?;
    let mut unsupported_analysis = architecture_diagnostics.unsupported_analysis().to_vec();
    unsupported_analysis.extend(
        behavioral_semantics
            .graph()
            .unsupported_semantics()
            .iter()
            .map(|value| format!("intended_bfg:{value}")),
    );
    if let Some(models) = &analysis_models {
        unsupported_analysis.extend(
            models
                .semantic
                .model()
                .unsupported_semantics()
                .iter()
                .map(|value| format!("semantic_analysis:{value}")),
        );
        unsupported_analysis.extend(
            models
                .state_effect
                .model()
                .unsupported_semantics()
                .iter()
                .map(|value| format!("state_effect_analysis:{value}")),
        );
        unsupported_analysis.extend(
            models
                .information_flow
                .model()
                .unsupported_semantics()
                .iter()
                .map(|value| format!("information_flow_analysis:{value}")),
        );
        unsupported_analysis.extend(
            models
                .environmental
                .model()
                .unsupported_semantics()
                .iter()
                .map(|value| format!("environmental_analysis:{value}")),
        );
    }
    if let Some(realization) = &behavioral_realization {
        unsupported_analysis.extend(
            realization
                .graph()
                .unsupported_semantics()
                .iter()
                .map(|value| format!("behavioral_realization:{value}")),
        );
    }
    unsupported_analysis.extend(
        source_architecture
            .model()
            .unsupported_semantics()
            .iter()
            .map(|value| format!("source_architecture:{value}")),
    );
    unsupported_analysis.sort();
    unsupported_analysis.dedup();
    Ok((
        result_from_evaluation(
            prepared,
            &evaluation,
            &architecture_diagnostics,
            unsupported_analysis,
        )?,
        ccg.clone(),
        behavioral_semantics.graph().clone(),
    ))
}

#[derive(Clone)]
struct PreparedAudit {
    observed_files: SourceView,
    standard: LoadedStandard,
    rust_tests: Vec<crate::rust_test_analyzer::RustTestFact>,
    rust_test_observations: Vec<RustTestObservation>,
    ownerships: Vec<SourceOwnership>,
    native_source_ownerships: Vec<SourceOwnership>,
    ccg_compilation: CcgCompilation,
    snapshot: RepositorySnapshot,
    finding_governance: Option<FindingGovernanceDocument>,
    profiles: ResolvedProfiles,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum ProjectGovernanceState {
    Declared,
    Absent,
    Invalid,
}

#[derive(Clone)]
struct PreparedAnalysis {
    observed_files: SourceView,
    observation: RepositoryObservation,
    observation_policy: ObservationPolicy,
    source_manifest: SourceManifest,
    source_identity: String,
    project_state: ProjectGovernanceState,
    project_detail: Option<String>,
    project_document: Option<LoadedDocument>,
    project_configuration: Option<ProjectConfiguration>,
    standard: LoadedStandard,
    rust_tests: Vec<RustTestObservation>,
    ccg_compilation: CcgCompilation,
    ownerships: Vec<SourceOwnership>,
    native_source_ownerships: Vec<SourceOwnership>,
    ownership_diagnostics: Vec<SourceOwnershipDiagnostic>,
    profiles: ResolvedProfiles,
}

struct LoadedProjectAuthority {
    state: ProjectGovernanceState,
    detail: Option<String>,
    document: Option<LoadedDocument>,
    configuration: Option<ProjectConfiguration>,
    observation_policy: ObservationPolicy,
}

impl PreparedAnalysis {
    fn ccg(&self) -> Option<&ContractCoherencyGraph> {
        self.ccg_compilation.graph()
    }

    fn project_id(&self) -> Option<&str> {
        (self.project_state == ProjectGovernanceState::Declared)
            .then(|| self.ccg()?.root().map(|module| module.contract().id()))
            .flatten()
    }
}

#[allow(clippy::too_many_lines)]
fn build_affected_snapshot(
    prepared: &PreparedAnalysis,
    psm: &ProgramSemanticModel,
    state_effect: &StateEffectAnalysisEvaluation,
    semantic_conformance: Option<&SemanticConformanceEvaluation>,
) -> Result<AffectedSnapshot, AuditError> {
    let mut inputs = Vec::with_capacity(prepared.observed_files.len());
    let mut units = Vec::new();
    let evaluation_key = prepared_evaluation_key(prepared, psm)?;
    units.push(affected_unit(
        "evaluation:input-key",
        AffectedUnitKind::Projection,
        evaluation_key.digest(),
        Vec::new(),
    )?);
    for (path, bytes) in &prepared.observed_files {
        let digest = format!("sha256:{:x}", Sha256::digest(bytes));
        inputs.push(
            AffectedInput::new(
                path,
                &digest,
                u64::try_from(bytes.len())
                    .map_err(|_| AuditError::InputMismatch(path.clone().into()))?,
            )
            .map_err(|error| AuditError::AffectedAnalysis(error.to_string().into()))?,
        );
        units.push(affected_unit(
            format!("authority:{path}"),
            AffectedUnitKind::AuthorityInput,
            digest,
            Vec::new(),
        )?);
    }
    let standard_id = format!(
        "authority:standard:{}@{}",
        prepared.standard.bundle.id(),
        prepared.standard.bundle.edition()
    );
    units.push(affected_unit(
        &standard_id,
        AffectedUnitKind::AuthorityInput,
        prepared.standard.bundle.digest(),
        Vec::new(),
    )?);

    units.push(affected_unit(
        "authority:installed-operation-summaries",
        AffectedUnitKind::AuthorityInput,
        crate::standard::installed_operation_summaries_digest(),
        Vec::new(),
    )?);

    let ownership_by_path = prepared
        .ownerships
        .iter()
        .map(|ownership| (ownership.source_path(), ownership))
        .collect::<BTreeMap<_, _>>();
    for ownership in &prepared.ownerships {
        units.push(affected_unit(
            format!("source:{}", ownership.source_path()),
            AffectedUnitKind::SourceArtifact,
            serialized_digest(ownership)?,
            vec![format!("authority:{}", ownership.source_path())],
        )?);
    }

    let symbols_by_id = psm.symbols().iter().fold(
        BTreeMap::<&str, Vec<&crate::program_semantics::ExecutableSymbol>>::new(),
        |mut index, symbol| {
            index.entry(symbol.id()).or_default().push(symbol);
            index
        },
    );
    let symbol_ids = symbols_by_id.keys().copied().collect::<BTreeSet<_>>();
    for (symbol_id, symbols) in symbols_by_id {
        let dependencies = symbols
            .iter()
            .filter(|symbol| ownership_by_path.contains_key(symbol.source_path()))
            .map(|symbol| format!("source:{}", symbol.source_path()))
            .collect::<Vec<_>>();
        if !dependencies.is_empty() {
            units.push(affected_unit(
                format!("symbol:{symbol_id}"),
                AffectedUnitKind::Symbol,
                serialized_digest(&symbols)?,
                dependencies,
            )?);
        }
    }
    let calls_by_id = psm.calls().iter().fold(
        BTreeMap::<&str, Vec<&crate::program_semantics::ProgramCall>>::new(),
        |mut index, call| {
            index.entry(call.id()).or_default().push(call);
            index
        },
    );
    for (call_id, calls) in calls_by_id {
        let mut dependencies = Vec::new();
        for call in &calls {
            dependencies.push(format!("symbol:{}", call.caller()));
            if let Some(callee) = call.callee().filter(|callee| symbol_ids.contains(*callee)) {
                dependencies.push(format!("symbol:{callee}"));
            }
        }
        units.push(affected_unit(
            format!("call:{call_id}"),
            AffectedUnitKind::CallRelationship,
            serialized_digest(&calls)?,
            dependencies,
        )?);
    }
    // Affected-unit identity must survive unrelated exact-source changes.
    // Native PSM IDs remain exact-snapshot identities; translate only this
    // dependency graph to stable source-location keys and semantic digests.
    let mut stable_symbols = BTreeMap::<&str, String>::new();
    let mut native_effect_dependencies = BTreeMap::<&str, Vec<String>>::new();
    // A catalog revision can change the witness without changing its effect label.
    let mut native_catalogs = BTreeSet::new();
    for (caller, digest) in state_effect.model().native_catalog_dependencies() {
        let id = format!("authority:native-operation-summaries:{digest}");
        if native_catalogs.insert(id.clone()) {
            units.push(affected_unit(
                &id,
                AffectedUnitKind::AuthorityInput,
                digest,
                Vec::new(),
            )?);
        }
        native_effect_dependencies
            .entry(caller)
            .or_default()
            .push(id);
    }
    if let Some(graphs) = psm.native_graphs() {
        let native_owned_paths = prepared
            .native_source_ownerships
            .iter()
            .map(SourceOwnership::source_path)
            .collect::<BTreeSet<_>>();
        for graph in graphs {
            for symbol in &graph.symbols {
                if !native_owned_paths.contains(symbol.declaration.path.as_str()) {
                    continue;
                }
                let identity = serialized_digest(&(
                    graph.language.as_str(),
                    symbol.package.as_str(),
                    symbol.kind.as_str(),
                    symbol.name.as_str(),
                    symbol.receiver_type.as_deref(),
                    symbol.declaration.path.as_str(),
                    symbol.declaration.start_byte,
                ))?;
                stable_symbols.insert(symbol.id.as_str(), format!("symbol:native:{identity}"));
            }
            // Top-level Go declarations use stable source-location identities.
            // Their content digest excludes receipt and exact-snapshot IDs so
            // unrelated source changes preserve reuse.
            if let Some(declarations) = &graph.source_declarations {
                for declaration in declarations {
                    if !native_owned_paths.contains(declaration.declaration.path.as_str()) {
                        continue;
                    }
                    let identity = serialized_digest(&(
                        graph.language.as_str(),
                        declaration.package.as_str(),
                        declaration.kind.as_str(),
                        declaration.name.as_str(),
                        declaration.declaration.path.as_str(),
                        declaration.declaration.start_byte,
                    ))?;
                    units.push(affected_unit(
                        format!("declaration:native:{identity}"),
                        AffectedUnitKind::Symbol,
                        serialized_digest(&(
                            &declaration.package,
                            &declaration.fortress_module,
                            &declaration.name,
                            &declaration.kind,
                            &declaration.type_form,
                            &declaration.type_string,
                            declaration.exported,
                            &declaration.declaration,
                        ))?,
                        vec![format!("source:{}", declaration.declaration.path)],
                    )?);
                }
            }
            for symbol in &graph.symbols {
                let Some(stable_id) = stable_symbols.get(symbol.id.as_str()) else {
                    continue;
                };
                units.push(affected_unit(
                    stable_id,
                    AffectedUnitKind::Symbol,
                    serialized_digest(&(
                        &symbol.package,
                        &symbol.fortress_module,
                        &symbol.name,
                        &symbol.kind,
                        &symbol.signature,
                        &symbol.receiver_type,
                        &symbol.declaration,
                        symbol.has_body,
                    ))?,
                    vec![format!("source:{}", symbol.declaration.path)],
                )?);
            }
            for access in &graph.state_accesses {
                if native_owned_paths.contains(access.root.path.as_str()) {
                    native_effect_dependencies
                        .entry(access.symbol.as_str())
                        .or_default()
                        .push(format!("source:{}", access.root.path));
                }
            }
            let shared = crate::program_semantics::native_graph::NativeGraphCall::shared_starts(
                graph
                    .calls
                    .iter()
                    .map(|c| (c.site.path.as_str(), c.site.start_byte)),
            );
            for call in &graph.calls {
                let Some(caller_key) = stable_symbols.get(call.caller.as_str()) else {
                    continue;
                };
                let target_key = call
                    .callee
                    .as_deref()
                    .and_then(|callee| stable_symbols.get(callee));
                let mut dependencies = vec![caller_key.clone()];
                if let Some(callee) = target_key {
                    dependencies.push(callee.clone());
                }
                let start = (call.site.path.as_str(), call.site.start_byte);
                let identity = if shared.contains(&start) {
                    serialized_digest(&(
                        graph.language.as_str(),
                        start.0,
                        start.1,
                        call.site.end_byte,
                    ))?
                } else {
                    serialized_digest(&(graph.language.as_str(), start.0, start.1))?
                };
                let links = native_effect_dependencies
                    .entry(call.caller.as_str())
                    .or_default();
                links.push(format!("call:native:{identity}"));
                if let Some(key) =
                    target_key.filter(|key| !call.constant_unreachable && *key != caller_key)
                {
                    links.push(format!("effect:{}", key.trim_start_matches("symbol:")));
                }
                let target = target_key.map(String::as_str).or(call.callee.as_deref());
                units.push(affected_unit(
                    format!("call:native:{identity}"),
                    AffectedUnitKind::CallRelationship,
                    serialized_digest(&(
                        caller_key,
                        target,
                        &call.standard_function,
                        call.constant_unreachable,
                        if call.negates_result {
                            serde_json::Value::from("NEGATED")
                        } else {
                            serde_json::Value::from(call.forwards_result)
                        },
                        &call.resolution,
                        &call.activation,
                        &call.site,
                    ))?,
                    dependencies,
                )?);
            }
        }
    }
    let calls_by_caller = psm.calls().iter().fold(
        BTreeMap::<&str, Vec<&crate::program_semantics::ProgramCall>>::new(),
        |mut index, call| {
            index.entry(call.caller()).or_default().push(call);
            index
        },
    );
    let summaries_by_symbol = state_effect.model().summaries().iter().fold(
        BTreeMap::<&str, Vec<&crate::state_effect_analysis::StateEffectSummary>>::new(),
        |mut index, summary| {
            index.entry(summary.symbol()).or_default().push(summary);
            index
        },
    );
    let effect_symbols = summaries_by_symbol.keys().copied().collect::<BTreeSet<_>>();
    for (symbol, summaries) in summaries_by_symbol {
        let native_key = stable_symbols
            .get(symbol)
            .map(|key| key.trim_start_matches("symbol:"));
        let unit_key = native_key.unwrap_or(symbol);
        let mut dependencies = vec![
            format!("symbol:{unit_key}"),
            "authority:installed-operation-summaries".into(),
        ];
        dependencies.extend(
            native_effect_dependencies
                .remove(symbol)
                .unwrap_or_default(),
        );
        dependencies.extend(
            prepared
                .observed_files
                .keys()
                .filter(|path| {
                    crate::affected_analysis::classify_authority_path(path)
                        == crate::affected_analysis::AuthorityInputKind::EffectSummary
                })
                .map(|path| format!("authority:{path}")),
        );
        for call in calls_by_caller.get(symbol).into_iter().flatten() {
            dependencies.push(format!("call:{}", call.id()));
            if let Some(callee) = call
                .callee()
                .filter(|callee| *callee != symbol)
                .filter(|callee| effect_symbols.contains(*callee))
            {
                dependencies.push(format!("effect:{callee}"));
            }
        }
        let digest = if native_key.is_some() {
            let mut observations = Vec::new();
            for summary in &summaries {
                for evidence in summary.effect_evidence() {
                    let chain = evidence
                        .call_chain()
                        .iter()
                        .map(|id| {
                            stable_symbols.get(id.as_str()).ok_or_else(|| {
                                AuditError::AffectedAnalysis(
                                    "native effect witness lacks a stable symbol".into(),
                                )
                            })
                        })
                        .collect::<Result<Vec<_>, _>>()?;
                    observations.push(serialized_digest(&(
                        evidence.operation_site_id(),
                        evidence.effect(),
                        evidence.classification_authority(),
                        evidence.entry_execution_provenance(),
                        evidence.source_execution_provenance(),
                        chain,
                    ))?);
                }
            }
            observations.sort();
            let facts = summaries
                .iter()
                .map(|summary| {
                    (
                        summary.direct_effects(),
                        summary.transitive_effects(),
                        summary.uncertainty(),
                    )
                })
                .collect::<Vec<_>>();
            serialized_digest(&(facts, observations))?
        } else {
            serialized_digest(&summaries)?
        };
        units.push(affected_unit(
            format!("effect:{unit_key}"),
            AffectedUnitKind::Effect,
            digest,
            dependencies,
        )?);
        let capabilities = summaries
            .iter()
            .map(|summary| {
                (
                    summary.direct_capabilities(),
                    summary.transitive_capabilities(),
                )
            })
            .collect::<Vec<_>>();
        units.push(affected_unit(
            format!("capability:{unit_key}"),
            AffectedUnitKind::Capability,
            serialized_digest(&capabilities)?,
            vec![format!("effect:{unit_key}")],
        )?);
    }

    let mut content_evidence = Vec::new();
    let mut owned_content = BTreeMap::new();
    if crate::standard::supports_content(prepared.standard.bundle.edition())
        && prepared
            .profiles
            .rule_applicable(crate::placement::REPO_MODULE_RULE_ID)
    {
        add_content_dependencies(
            prepared,
            &standard_id,
            &mut units,
            &mut content_evidence,
            &mut owned_content,
        )?;
    }

    if let Some(ccg) = prepared.ccg() {
        // A declared capability dependency can cross a process or language
        // boundary even when neither compiler observes a direct call.
        let mut providers = BTreeMap::<&str, Vec<String>>::new();
        for edge in ccg.direct_requirements() {
            if edge.consumer() != edge.provider() {
                providers
                    .entry(edge.consumer())
                    .or_default()
                    .push(format!("module:{}", edge.provider()));
            }
        }
        for (module_id, module) in ccg.modules() {
            let contract_path = module.contract_path();
            if crate::standard::has_generated_docs(ccg.standard_edition()) {
                let intent = crate::documentation::readme_intent(
                    module.contract(),
                    module.path(),
                    &prepared.observed_files,
                )
                .map_err(|e| AuditError::AffectedAnalysis(e.into()))?;
                let readme =
                    contract_path.trim_end_matches("contract.json").to_owned() + "README.md";
                units.push(affected_unit(
                    format!("readme-review:{readme}"),
                    AffectedUnitKind::Projection,
                    serialized_digest(&intent)?,
                    Vec::new(),
                )?);
            }
            let mut dependencies = providers.remove(module_id.as_str()).unwrap_or_default();
            if let Some(observations) = owned_content.remove(contract_path) {
                dependencies.extend(observations);
            }
            if prepared.observed_files.contains_key(contract_path) {
                dependencies.push(format!("authority:{contract_path}"));
            }
            dependencies.extend(
                prepared
                    .ownerships
                    .iter()
                    .filter(|ownership| ownership.owner() == module_id)
                    .map(|ownership| format!("source:{}", ownership.source_path())),
            );
            dependencies.extend(
                prepared
                    .native_source_ownerships
                    .iter()
                    .filter(|ownership| ownership.owner() == module_id)
                    .map(|ownership| format!("source:{}", ownership.source_path())),
            );
            let native_manifest = contract_path
                .strip_suffix("contract.json")
                .map(|directory| format!("{directory}go.mod"));
            if let Some(manifest) =
                native_manifest.filter(|manifest| prepared.observed_files.contains_key(manifest))
            {
                dependencies.push(format!("authority:{manifest}"));
                let sum = format!("{}go.sum", manifest.strip_suffix("go.mod").unwrap());
                if prepared.observed_files.contains_key(&sum) {
                    dependencies.push(format!("authority:{sum}"));
                }
            }
            for ownership in prepared
                .native_source_ownerships
                .iter()
                .filter(|ownership| ownership.owner() == module_id)
                .filter(|ownership| ownership.source_path().strip_suffix(".go").is_some())
            {
                dependencies.extend(go_source_manifest_dependencies(
                    ownership.source_path(),
                    &prepared.observed_files,
                ));
            }
            if prepared.observed_files.contains_key("go.work") {
                dependencies.push("authority:go.work".into());
            }
            dependencies.extend(
                psm.symbols()
                    .iter()
                    .filter(|symbol| symbol.fortress_module() == module_id)
                    .map(|symbol| format!("effect:{}", symbol.id())),
            );
            dependencies.extend(
                psm.executable_origins()
                    .filter(|(_, owner, _)| *owner == module_id)
                    .filter_map(|(id, _, _)| stable_symbols.get(id))
                    .map(|key| format!("effect:{}", key.trim_start_matches("symbol:"))),
            );
            units.push(affected_unit(
                format!("module:{module_id}"),
                AffectedUnitKind::Module,
                format!(
                    "sha256:{:x}",
                    Sha256::digest(format!("{module_id}\0{}", module.path()).as_bytes())
                ),
                dependencies,
            )?);
        }
    }

    let mut finding_ids = Vec::new();
    let mut defeater_ids = Vec::new();
    if let Some(evaluation) = semantic_conformance {
        let mut module_effect_dependencies = BTreeMap::<String, Vec<String>>::new();
        for symbol in psm.symbols() {
            module_effect_dependencies
                .entry(symbol.fortress_module().into())
                .or_default()
                .push(format!("effect:{}", symbol.id()));
        }
        let mut defeater_owners = BTreeMap::<String, String>::new();
        for module in evaluation.model().modules() {
            for reference in module.defeater_refs() {
                defeater_owners
                    .entry(reference.clone())
                    .or_insert_with(|| module.module().into());
            }
        }
        for module in evaluation.model().modules() {
            let mut dependencies = vec![format!("module:{}", module.module()), standard_id.clone()];
            dependencies.extend(
                module_effect_dependencies
                    .get(module.module())
                    .into_iter()
                    .flatten()
                    .cloned(),
            );
            dependencies.extend(
                module
                    .defeater_refs()
                    .iter()
                    .map(|reference| format!("defeater:{reference}")),
            );
            units.push(affected_unit(
                format!("claim:module:{}", module.module()),
                AffectedUnitKind::ConformanceClaim,
                serialized_digest(module)?,
                dependencies,
            )?);
        }
        for defeater in evaluation.model().defeaters() {
            let mut dependencies = vec![standard_id.clone()];
            if let Some(module) = defeater_owners.get(defeater.id()) {
                dependencies.push(format!("module:{module}"));
                dependencies.extend(
                    module_effect_dependencies
                        .get(module)
                        .into_iter()
                        .flatten()
                        .cloned(),
                );
            }
            let id = format!("defeater:{}", defeater.id());
            units.push(affected_unit(
                &id,
                AffectedUnitKind::Defeater,
                serialized_digest(defeater)?,
                dependencies,
            )?);
            defeater_ids.push(id);
        }
        for finding in evaluation.findings() {
            let module = finding
                .entities()
                .iter()
                .find(|entity| evaluation.model().module(entity).is_some())
                .cloned();
            let dependencies = module.map_or_else(
                || vec![standard_id.clone()],
                |module| vec![format!("claim:module:{module}")],
            );
            let id = format!("finding:{}", finding.finding_id());
            units.push(affected_unit(
                &id,
                AffectedUnitKind::Finding,
                serialized_digest(finding)?,
                dependencies,
            )?);
            finding_ids.push(id);
        }
    }

    let governance_authority = prepared
        .observed_files
        .contains_key(FINDING_GOVERNANCE_PATH)
        .then(|| format!("authority:{FINDING_GOVERNANCE_PATH}"));
    let mut evidence_dependencies = finding_ids.clone();
    evidence_dependencies.extend(defeater_ids);
    evidence_dependencies.extend(governance_authority);
    if let Some(ccg) = prepared.ccg() {
        let bindings = authored_verification_bindings(&prepared.observed_files)?;
        add_verification_dependencies(ccg, &bindings, &mut units, &mut evidence_dependencies)?;
    }
    evidence_dependencies.extend(content_evidence);
    evidence_dependencies.push(standard_id.clone());
    units.push(affected_unit(
        "evidence:repository",
        AffectedUnitKind::Evidence,
        serialized_digest(&evidence_dependencies)?,
        evidence_dependencies,
    )?);

    let source_units = units
        .iter()
        .filter(|unit| unit.kind() == AffectedUnitKind::SourceArtifact)
        .map(|unit| unit.id().to_owned())
        .collect::<Vec<_>>();
    let symbol_call_units = units
        .iter()
        .filter(|unit| {
            matches!(
                unit.kind(),
                AffectedUnitKind::Symbol | AffectedUnitKind::CallRelationship
            )
        })
        .map(|unit| unit.id().to_owned())
        .collect::<Vec<_>>();
    let module_units = units
        .iter()
        .filter(|unit| unit.kind() == AffectedUnitKind::Module)
        .map(|unit| unit.id().to_owned())
        .collect::<Vec<_>>();
    let claim_units = units
        .iter()
        .filter(|unit| {
            matches!(
                unit.kind(),
                AffectedUnitKind::ConformanceClaim
                    | AffectedUnitKind::Defeater
                    | AffectedUnitKind::Finding
            )
        })
        .map(|unit| unit.id().to_owned())
        .collect::<Vec<_>>();
    let responsibility_units = prepared
        .observed_files
        .keys()
        .filter(|path| {
            if crate::standard::has_generated_docs(prepared.standard.bundle.edition()) {
                path.as_str() == "contract.json" || path.ends_with("/contract.json")
            } else {
                path.as_str() == "_docs/code_docs.md" || path.ends_with("/_docs/code_docs.md")
            }
        })
        .map(|path| format!("authority:{path}"))
        .collect::<Vec<_>>();
    let authority_units = |kind| {
        prepared
            .observed_files
            .keys()
            .filter(|path| crate::affected_analysis::classify_authority_path(path) == kind)
            .map(|path| format!("authority:{path}"))
            .collect::<Vec<_>>()
    };
    let mut function_contract_units =
        authority_units(crate::affected_analysis::AuthorityInputKind::FunctionContract);
    function_contract_units.extend(authority_units(
        crate::affected_analysis::AuthorityInputKind::NativeFunctionContract,
    ));
    let summary_authority_units =
        authority_units(crate::affected_analysis::AuthorityInputKind::EffectSummary);
    let state_contract_units =
        authority_units(crate::affected_analysis::AuthorityInputKind::StateContract);
    let information_flow_policy_units =
        authority_units(crate::affected_analysis::AuthorityInputKind::InformationFlowPolicy);
    let environment_contract_units =
        authority_units(crate::affected_analysis::AuthorityInputKind::EnvironmentContract);
    let behavioral_contract_units = authority_units(
        crate::affected_analysis::AuthorityInputKind::BehavioralRealizationContract,
    );
    let cargo_authority_units =
        authority_units(crate::affected_analysis::AuthorityInputKind::CargoAuthority);
    let mut native_source_units = Vec::new();
    let mut go_native_source_units = Vec::new();
    for ownership in &prepared.native_source_ownerships {
        let path = ownership.source_path();
        let mut dependencies = vec![
            format!("authority:{path}"),
            format!("authority:{PROJECT_CONFIGURATION_PATH}"),
        ];
        if path.strip_suffix(".go").is_some() {
            dependencies.extend(go_source_manifest_dependencies(
                path,
                &prepared.observed_files,
            ));
        }
        if let Some(module) = prepared
            .ccg()
            .and_then(|ccg| ccg.modules().get(ownership.owner()))
        {
            dependencies.push(format!("authority:{}", module.contract_path()));
        }
        let id = format!("source:{path}");
        units.push(affected_unit(
            &id,
            AffectedUnitKind::SourceArtifact,
            serialized_digest(ownership)?,
            dependencies,
        )?);
        if path.strip_suffix(".go").is_some() {
            go_native_source_units.push(id.clone());
        }
        native_source_units.push(id);
    }
    let mut projection_ids = Vec::new();
    for kind in [
        ProjectionKind::Ccg,
        ProjectionKind::Bfg,
        ProjectionKind::Psm,
        ProjectionKind::Semantic,
        ProjectionKind::StateEffect,
        ProjectionKind::SemanticConformance,
        ProjectionKind::InformationFlow,
        ProjectionKind::Environmental,
        ProjectionKind::RealizedBfg,
        ProjectionKind::References,
        ProjectionKind::SourceArtifacts,
        ProjectionKind::Audit,
    ] {
        let mut dependencies = match kind {
            ProjectionKind::Ccg => module_units.clone(),
            ProjectionKind::Bfg => {
                let mut value = module_units.clone();
                value.push("projection:ccg".into());
                value
            }
            ProjectionKind::Psm => {
                let mut value = source_units.clone();
                value.extend(symbol_call_units.clone());
                value.extend(go_native_source_units.clone());
                value.extend(cargo_authority_units.clone());
                value
            }
            ProjectionKind::Semantic => {
                let mut value = vec!["projection:psm".into()];
                value.extend(function_contract_units.clone());
                value
            }
            ProjectionKind::StateEffect => {
                let mut value = vec!["projection:semantic".into()];
                value.extend(state_contract_units.clone());
                value.extend(summary_authority_units.clone());
                value.push("authority:installed-operation-summaries".into());
                value.extend(native_catalogs.iter().cloned());
                value
            }
            ProjectionKind::InformationFlow => {
                let mut value = vec![
                    "projection:semantic".into(),
                    "projection:state-effect".into(),
                ];
                value.extend(information_flow_policy_units.clone());
                value
            }
            ProjectionKind::Environmental => {
                let mut value = vec![
                    "projection:information-flow".into(),
                    "projection:state-effect".into(),
                ];
                value.extend(environment_contract_units.clone());
                value
            }
            ProjectionKind::SemanticConformance => {
                let mut value = claim_units.clone();
                value.push("projection:state-effect".into());
                value
            }
            ProjectionKind::RealizedBfg => {
                let mut value = vec![
                    "projection:bfg".into(),
                    "projection:psm".into(),
                    "projection:semantic".into(),
                    "projection:state-effect".into(),
                    "projection:information-flow".into(),
                    "projection:environmental".into(),
                ];
                value.extend(behavioral_contract_units.clone());
                value
            }
            ProjectionKind::References => {
                let mut value = module_units.clone();
                value.extend(source_units.clone());
                value.extend(native_source_units.clone());
                value.extend(responsibility_units.clone());
                value
            }
            ProjectionKind::SourceArtifacts => {
                let mut value = source_units.clone();
                value.extend(native_source_units.clone());
                value.extend(responsibility_units.clone());
                value.extend(cargo_authority_units.clone());
                value
            }
            ProjectionKind::Audit => {
                let mut value = vec!["evidence:repository".into()];
                value.extend(projection_ids.clone());
                value
            }
        };
        if projection_uses_standard(kind) {
            dependencies.push(standard_id.clone());
        }
        let id = format!("projection:{}", kind.as_str());
        units.push(affected_unit(
            &id,
            AffectedUnitKind::Projection,
            format!(
                "sha256:{:x}",
                Sha256::digest(projection_generator_version(kind).as_bytes())
            ),
            dependencies,
        )?);
        projection_ids.push(id);
    }
    let mut certification_dependencies = projection_ids;
    certification_dependencies.push("evidence:repository".into());
    units.push(affected_unit(
        "certification:full-snapshot",
        AffectedUnitKind::CertificationObligation,
        format!(
            "sha256:{:x}",
            Sha256::digest(crate::certification::CERTIFICATION_SEMANTIC_VERSION.as_bytes())
        ),
        certification_dependencies,
    )?);
    AffectedSnapshot::new(prepared.source_identity.clone(), inputs, units)
        .map_err(|error| AuditError::AffectedAnalysis(error.to_string().into()))
}

fn prepared_evaluation_key(
    prepared: &PreparedAnalysis,
    psm: &ProgramSemanticModel,
) -> Result<EvaluationKey, AuditError> {
    Ok(EvaluationKey::new(
        prepared.source_manifest.entries_digest(),
        psm.evaluation_context_digest()
            .map_err(|e| AuditError::InputMismatch(e.to_string().into()))?,
        prepared_authority_binding(prepared)?.digest(),
    ))
}

fn prepared_authority_binding(prepared: &PreparedAnalysis) -> Result<AuthorityBinding, AuditError> {
    let project_digest = prepared.project_document.as_ref().map_or_else(
        || {
            format!(
                "sha256:{:x}",
                Sha256::digest(b"project-authority-absent-v1")
            )
        },
        |document| format!("sha256:{:x}", Sha256::digest(&document.bytes)),
    );
    let finding_digest = prepared
        .observed_files
        .bytes(FINDING_GOVERNANCE_PATH)
        .map(|bytes| format!("sha256:{:x}", Sha256::digest(bytes)));
    Ok(AuthorityBinding::new(
        prepared.standard.bundle.digest(),
        prepared.standard.bundle.edition(),
        prepared.profiles.authority_digests().to_vec(),
        project_digest,
        serialized_digest(&prepared.ownerships)?,
        None,
        finding_digest,
    ))
}

#[derive(Clone, Copy)]
pub(crate) enum NativeAuthorityScope<'a> {
    Observation,
    TestDiscovery,
    Dependencies,
    DependenciesWithTests(&'a [CcgObservedTestFact]),
    DependenciesWithIntent,
    ProgramComposition,
    EnvironmentComposition,
    AuthoredReturn,
    AuthoredEffect(&'a str),
}

pub(crate) struct NativeObservationBinding {
    pub(crate) source_fingerprint: String,
    pub(crate) source_manifest_digest: String,
    pub(crate) authority_digest: String,
    pub(crate) dependency_ownership: Option<SourceOwnershipResolution>,
    pub(crate) dependency_intent: Option<ContractCoherencyGraph>,
    pub(crate) logical_contracts: BTreeSet<String>,
    pub(crate) native_return_contracts:
        Option<Vec<crate::contract_coherency::DistributedContractOwnership>>,
    pub(crate) native_return_authority_available: bool,
    pub(crate) native_effect_policy: Option<NativeEffectPolicyBinding>,
    composition: Option<Box<PreparedAnalysis>>,
    environment_composition: bool,
}

pub(crate) struct NativeEffectPolicyBinding {
    pub(crate) ownership: SourceOwnership,
    pub(crate) contract_path: String,
    pub(crate) contract_digest: String,
    pub(crate) policy: Option<crate::contract_coherency::ModuleSemanticPolicy>,
}

/// Prepares exact source and the existing selected authority for native observation.
pub(crate) fn bind_native_observation_source(
    source: &SourceView,
    language: &str,
    scope: NativeAuthorityScope<'_>,
) -> Result<NativeObservationBinding, AuditError> {
    let prepared = match scope {
        NativeAuthorityScope::TestDiscovery => prepare_view_with_tests(source.clone(), None)?,
        NativeAuthorityScope::DependenciesWithTests(tests) => {
            prepare_view_with_tests(source.clone(), Some(tests))?
        }
        _ => prepare_analysis_from_view(source.clone())?,
    };
    bind_prepared_native_source(prepared, language, scope)
}

fn bind_prepared_native_source(
    prepared: PreparedAnalysis,
    language: &str,
    scope: NativeAuthorityScope<'_>,
) -> Result<NativeObservationBinding, AuditError> {
    validate_native_observation_authority(&prepared, language)?;
    let authority_digest = prepared_authority_binding(&prepared)?.digest();
    let dependency_ownership = match scope {
        NativeAuthorityScope::Observation | NativeAuthorityScope::TestDiscovery => None,
        NativeAuthorityScope::Dependencies
        | NativeAuthorityScope::DependenciesWithTests(_)
        | NativeAuthorityScope::DependenciesWithIntent
        | NativeAuthorityScope::ProgramComposition => Some(
            native_dependency_ownership(&prepared)
                .with_physical_fallback(&prepared.native_source_ownerships),
        ),
        NativeAuthorityScope::AuthoredReturn
        | NativeAuthorityScope::AuthoredEffect(_)
        | NativeAuthorityScope::EnvironmentComposition => {
            Some(native_dependency_ownership(&prepared))
        }
    };
    let dependency_intent = if matches!(scope, NativeAuthorityScope::DependenciesWithIntent)
        && prepared.project_state == ProjectGovernanceState::Declared
        && prepared.ccg_compilation.is_success()
    {
        prepared.ccg().cloned()
    } else {
        None
    };
    let native_return_contracts = if matches!(scope, NativeAuthorityScope::AuthoredReturn) {
        let contracts = prepared.ccg().map(|ccg| {
            ccg.governance_territories().discover(
                prepared.observed_files.keys().map(String::as_str),
                "native_function_contracts.json",
            )
        });
        Some(
            contracts
                .transpose()
                .map_err(|error| AuditError::ContractState(error.to_string().into()))?
                .unwrap_or_default(),
        )
    } else {
        None
    };
    let native_effect_policy = match (scope, dependency_ownership.as_ref()) {
        (NativeAuthorityScope::AuthoredEffect(path), Some(ownership)) => {
            native_effect_policy(&prepared, ownership, path)
        }
        _ => None,
    };
    let logical_contracts = prepared
        .project_configuration
        .as_ref()
        .into_iter()
        .flat_map(ProjectConfiguration::logical_modules)
        .map(crate::project::LogicalModuleDeclaration::contract)
        .filter(|path| {
            path.starts_with("_data/logical_modules/") && path.ends_with("/contract.json")
        })
        .map(str::to_owned)
        .collect();
    let native_return_authority_available = matches!(scope, NativeAuthorityScope::AuthoredReturn)
        && prepared.project_state == ProjectGovernanceState::Declared
        && prepared.ccg_compilation.is_success();
    let source_manifest_digest = prepared.source_manifest.entries_digest().to_owned();
    let (source_fingerprint, composition) = if matches!(
        scope,
        NativeAuthorityScope::ProgramComposition | NativeAuthorityScope::EnvironmentComposition
    ) {
        (prepared.source_identity.clone(), Some(Box::new(prepared)))
    } else {
        (prepared.source_identity, None)
    };
    Ok(NativeObservationBinding {
        source_fingerprint,
        source_manifest_digest,
        authority_digest,
        dependency_ownership,
        dependency_intent,
        logical_contracts,
        native_return_contracts,
        native_return_authority_available,
        native_effect_policy,
        composition,
        environment_composition: matches!(scope, NativeAuthorityScope::EnvironmentComposition),
    })
}

fn validate_native_observation_authority(
    prepared: &PreparedAnalysis,
    language: &str,
) -> Result<(), AuditError> {
    if prepared.project_state == ProjectGovernanceState::Invalid
        || (prepared.project_state == ProjectGovernanceState::Declared
            && (prepared.ccg().is_none() || !prepared.ownership_diagnostics.is_empty()))
        || prepared
            .project_configuration
            .as_ref()
            .is_some_and(|project| !project.observation_exclusions().is_empty())
    {
        return Err(AuditError::InputMismatch(
            format!("{language} observation requires explicit complete original authority with no authored exclusions").into(),
        ));
    }
    Ok(())
}

fn native_effect_policy(
    prepared: &PreparedAnalysis,
    ownership: &SourceOwnershipResolution,
    path: &str,
) -> Option<NativeEffectPolicyBinding> {
    if ownership
        .diagnostics()
        .iter()
        .any(|diagnostic| diagnostic.source_path() == path)
    {
        return None;
    }
    let mut owners = ownership
        .ownerships()
        .iter()
        .filter(|owner| owner.source_path() == path);
    let owner = owners.next()?;
    if owners.next().is_some() || owner.authority() != SourceOwnershipAuthority::DeclaredModule {
        return None;
    }
    let module = prepared.ccg()?.modules().get(owner.owner())?;
    Some(NativeEffectPolicyBinding {
        ownership: owner.clone(),
        contract_path: module.contract_path().to_owned(),
        contract_digest: module.digest().to_owned(),
        policy: module.contract().semantic_policy().cloned(),
    })
}

fn native_dependency_ownership(prepared: &PreparedAnalysis) -> SourceOwnershipResolution {
    let logical = prepared
        .project_configuration
        .as_ref()
        .map_or(&[][..], ProjectConfiguration::logical_modules);
    let logical_ids = logical
        .iter()
        .map(crate::project::LogicalModuleDeclaration::module)
        .collect::<BTreeSet<_>>();
    let mut physical = Vec::new();
    let mut known = BTreeSet::new();
    if let Some(ccg) = prepared.ccg() {
        for (id, module) in ccg.modules() {
            known.insert(id.clone());
            if !logical_ids.contains(id.as_str()) {
                physical.push(ModuleTerritory::new(id, module.path()));
            }
        }
    }
    resolve_inventory_ownership_with_logical_modules(
        prepared.observed_files.keys().map(String::as_str),
        &physical,
        logical,
        &known,
    )
}

fn go_source_manifest_dependencies(
    source_path: &str,
    files: &BTreeMap<String, Vec<u8>>,
) -> Vec<String> {
    let nearest_module = files
        .keys()
        .filter(|path| path.as_str() == "go.mod" || path.ends_with("/go.mod"))
        .filter(|path| source_path.starts_with(path.strip_suffix("go.mod").unwrap()))
        .max_by_key(|path| path.len());
    let mut dependencies = Vec::new();
    if let Some(module) = nearest_module {
        dependencies.push(format!("authority:{module}"));
        let sum = format!("{}go.sum", module.strip_suffix("go.mod").unwrap());
        if files.contains_key(&sum) {
            dependencies.push(format!("authority:{sum}"));
        }
    }
    for workspace in files
        .keys()
        .filter(|path| path.as_str() == "go.work" || path.ends_with("/go.work"))
        .filter(|path| source_path.starts_with(path.strip_suffix("go.work").unwrap()))
    {
        dependencies.push(format!("authority:{workspace}"));
        let directory = workspace.strip_suffix("go.work").unwrap();
        for name in ["go.work.sum", "vendor/modules.txt"] {
            let path = format!("{directory}{name}");
            if files.contains_key(&path) {
                dependencies.push(format!("authority:{path}"));
            }
        }
    }
    dependencies
}

fn content_producer_binding() -> (&'static str, String) {
    (
        "producer:governed-content",
        format!(
            "sha256:{:x}",
            Sha256::digest(crate::standard::CONTENT_EVALUATOR_VERSION.as_bytes())
        ),
    )
}

// Use the same observations as Snapshot. Content evidence does not become
// executable source or introduce fabricated edges into the program model.
fn add_content_dependencies(
    prepared: &PreparedAnalysis,
    standard_id: &str,
    units: &mut Vec<AffectedUnit>,
    evidence: &mut Vec<String>,
    owned_content: &mut BTreeMap<String, Vec<String>>,
) -> Result<(), AuditError> {
    use crate::placement::ContentObservation;
    // Inventory and applicability can change even without any recognized
    // payloads. Never reuse the whole verdict on an unclassified change.
    evidence.push("evaluation:input-key".to_owned());
    let Some(graph) = prepared.ccg() else {
        return Ok(());
    };
    let Ok(content) = crate::placement::assess_governed_content(&prepared.observed_files, graph)
    else {
        return Ok(());
    };
    let owners = content
        .filing
        .inventory()
        .entries()
        .iter()
        .map(|entry| (entry.path(), entry.module()))
        .collect::<BTreeMap<_, _>>();
    let (producer, digest) = content_producer_binding();
    units.push(affected_unit(
        producer,
        AffectedUnitKind::AuthorityInput,
        digest,
        Vec::new(),
    )?);
    evidence.push(producer.to_owned());
    for (path, fact) in &content.observations {
        let id = format!("evidence:content:{path}");
        let mut dependencies = vec![standard_id.to_owned(), producer.to_owned()];
        if prepared.observed_files.contains_key(path) {
            dependencies.push(format!("authority:{path}"));
        }
        if let Some(owner) = owners.get(path.as_str()) {
            let contract = if *owner == "." {
                "contract.json".to_owned()
            } else {
                format!("{owner}/contract.json")
            };
            if prepared.observed_files.contains_key(&contract) {
                dependencies.push(format!("authority:{contract}"));
                owned_content.entry(contract).or_default().push(id.clone());
            }
        }
        if let Some(originals) = content.source_dependencies.get(path) {
            dependencies.extend(originals.iter().map(|p| format!("authority:{p}")));
        }
        match fact {
            ContentObservation::Substantive { references } => {
                for reference in references {
                    if reference != path && content.observations.contains_key(reference) {
                        dependencies.push(format!("evidence:content:{reference}"));
                    } else {
                        dependencies.push(format!("authority:{reference}"));
                    }
                }
            }
            ContentObservation::Record {
                schema, references, ..
            } => {
                dependencies.push(format!("authority:{schema}"));
                for target in references
                    .values()
                    .flatten()
                    .filter(|target| *target != path)
                {
                    dependencies.push(format!("evidence:content:{target}"));
                }
            }
            ContentObservation::External { manifest, .. } => {
                dependencies.push(format!("evidence:content:{manifest}"));
            }
            ContentObservation::DerivedIndex { inputs, .. } => {
                dependencies.extend(inputs.keys().map(|p| format!("evidence:content:{p}")));
            }
            ContentObservation::Invalid { .. } | ContentObservation::Unresolved { .. } => {
                dependencies.push("evaluation:input-key".to_owned());
            }
            ContentObservation::Schema { .. } | ContentObservation::NativeBuildInput { .. } => {}
        }
        units.push(affected_unit(
            &id,
            AffectedUnitKind::Evidence,
            serialized_digest(fact)?,
            dependencies,
        )?);
        evidence.push(id);
    }
    Ok(())
}

/// Track the inputs to a verification obligation separately from reusable
/// source bytes. This index neither executes Tests nor admits prior results.
fn add_verification_dependencies(
    ccg: &ContractCoherencyGraph,
    bindings: &crate::provider_inputs::VerificationBindings,
    units: &mut Vec<AffectedUnit>,
    evidence: &mut Vec<String>,
) -> Result<(), AuditError> {
    let mut observed = BTreeMap::<&str, Vec<&CcgObservedTestFact>>::new();
    for fact in ccg.observed_tests().unwrap_or_default() {
        observed.entry(fact.id()).or_default().push(fact);
    }
    for (id, requirement) in ccg.requirements() {
        let owner = format!("module:{}", requirement.owner());
        let mut support = vec![owner.clone()];
        for test in requirement.tests() {
            let facts = observed.get(test.as_str());
            let mut dependencies = vec![owner.clone()];
            for fact in facts.into_iter().flatten() {
                dependencies.push(format!("authority:{}", fact.path()));
                if let Some(testing) = ccg.testing_module_for_source(fact.path()) {
                    dependencies.push(format!("module:{testing}"));
                }
            }
            let binding = format!("verification:test:{id}:{test}");
            units.push(affected_unit(
                &binding,
                AffectedUnitKind::CertificationObligation,
                serialized_digest(&(id, test, facts))?,
                dependencies,
            )?);
            support.push(binding);
        }
        let key = format!("verification:requirement:{id}");
        let intent = (
            requirement.feature(),
            requirement.statement(),
            requirement.tests(),
            requirement.external_verification(),
        );
        // Bind only the selected requirement's authored provider and selectors.
        // Execution availability is assessed separately and cannot be reused here.
        let digest = match bindings
            .requirements
            .binary_search_by(|b| b.requirement_id.as_str().cmp(id.as_str()))
        {
            Ok(index) => serialized_digest(&(intent, &bindings.requirements[index]))?,
            Err(_) => serialized_digest(&intent)?,
        };
        units.push(affected_unit(
            &key,
            AffectedUnitKind::CertificationObligation,
            digest,
            support,
        )?);
        evidence.push(key);
    }
    for (owner, module) in ccg.modules() {
        for guarantee in module.contract().guarantees() {
            let key = format!("verification:guarantee:{}", guarantee.id());
            let mut support = vec![format!("module:{owner}")];
            support.extend(
                guarantee
                    .requirements()
                    .iter()
                    .map(|id| format!("verification:requirement:{id}")),
            );
            units.push(affected_unit(
                &key,
                AffectedUnitKind::CertificationObligation,
                serialized_digest(guarantee)?,
                support,
            )?);
            evidence.push(key);
        }
    }
    Ok(())
}

fn affected_unit(
    id: impl Into<String>,
    kind: AffectedUnitKind,
    digest: impl Into<String>,
    mut dependencies: Vec<String>,
) -> Result<AffectedUnit, AuditError> {
    dependencies.sort();
    dependencies.dedup();
    AffectedUnit::new(id, kind, digest, dependencies)
        .map_err(|error| AuditError::AffectedAnalysis(error.to_string().into()))
}

fn serialized_digest(value: &impl Serialize) -> Result<String, AuditError> {
    let bytes = serde_json::to_vec(value).map_err(|source| {
        AuditError::AffectedAnalysis(
            format!("cannot serialize affected dependency: {source}").into(),
        )
    })?;
    Ok(format!("sha256:{:x}", Sha256::digest(bytes)))
}

fn projection_generator_version(kind: ProjectionKind) -> String {
    match kind {
        ProjectionKind::References => format!(
            "{AFFECTED_ANALYSIS_VERSION}+references-{}",
            crate::reference_resolution::REFERENCE_RESOLVER_SEMANTIC_VERSION
        ),
        ProjectionKind::Psm => crate::program_semantics::PROGRAM_SEMANTIC_MODEL_VERSION.into(),
        ProjectionKind::Semantic => crate::semantic_analysis::SEMANTIC_ANALYSIS_VERSION.into(),
        ProjectionKind::StateEffect => {
            crate::state_effect_analysis::STATE_EFFECT_ANALYSIS_VERSION.into()
        }
        ProjectionKind::SemanticConformance => {
            crate::semantic_conformance::SEMANTIC_CONFORMANCE_VERSION.into()
        }
        ProjectionKind::InformationFlow => {
            crate::information_flow::INFORMATION_FLOW_ANALYSIS_VERSION.into()
        }
        ProjectionKind::Environmental => {
            crate::environmental_semantics::ENVIRONMENTAL_ANALYSIS_VERSION.into()
        }
        ProjectionKind::SourceArtifacts => {
            crate::source_architecture::SOURCE_ARCHITECTURE_SEMANTIC_VERSION.into()
        }
        ProjectionKind::Audit => {
            format!(
                "{AFFECTED_ANALYSIS_VERSION}+audit-v{AUDIT_RESULT_SCHEMA_VERSION}+semantic-{}+source-{}+go-test-scope-1",
                crate::semantic_analysis::SEMANTIC_ANALYSIS_VERSION,
                crate::source_architecture::SOURCE_ARCHITECTURE_SEMANTIC_VERSION
            )
        }
        _ => AFFECTED_ANALYSIS_VERSION.into(),
    }
}

fn projection_dependencies(
    prepared: &PreparedAnalysis,
    kind: ProjectionKind,
) -> Result<Vec<ProjectionDependency>, AuditError> {
    let mut dependencies =
        projection_dependencies_from_files(&prepared.observed_files, &prepared.standard, kind)?;
    if kind == ProjectionKind::Psm {
        dependencies.push(
            ProjectionDependency::new(
                "repository:source-ownership",
                serialized_digest(&prepared.ownerships)?,
            )
            .map_err(|error| AuditError::AffectedAnalysis(error.to_string().into()))?,
        );
    }
    if kind == ProjectionKind::Audit {
        dependencies.push(
            ProjectionDependency::new(
                "repository:source-manifest",
                prepared.source_manifest.entries_digest(),
            )
            .map_err(|error| AuditError::AffectedAnalysis(error.to_string().into()))?,
        );
    }
    Ok(dependencies)
}

fn projection_dependencies_from_files(
    observed_files: &BTreeMap<String, Vec<u8>>,
    standard: &LoadedStandard,
    kind: ProjectionKind,
) -> Result<Vec<ProjectionDependency>, AuditError> {
    let mut dependencies = Vec::new();
    let generated = kind == ProjectionKind::SourceArtifacts
        && crate::standard::has_generated_docs(standard.bundle.edition());
    for (path, bytes) in observed_files {
        if generated
            && crate::affected_analysis::classify_authority_path(path)
                == crate::affected_analysis::AuthorityInputKind::SourceResponsibility
        {
            continue;
        }
        let Some(digest) = projection_file_digest(kind, path, bytes)? else {
            continue;
        };
        dependencies.push(
            ProjectionDependency::new(format!("repository:{path}"), digest)
                .map_err(|error| AuditError::AffectedAnalysis(error.to_string().into()))?,
        );
    }
    if matches!(
        kind,
        ProjectionKind::StateEffect
            | ProjectionKind::SemanticConformance
            | ProjectionKind::InformationFlow
            | ProjectionKind::Environmental
            | ProjectionKind::RealizedBfg
            | ProjectionKind::Audit
    ) {
        dependencies.push(
            ProjectionDependency::new(
                "standard:installed-operation-summaries",
                crate::standard::installed_operation_summaries_digest(),
            )
            .map_err(|error| AuditError::AffectedAnalysis(error.to_string().into()))?,
        );
    }
    if kind == ProjectionKind::Audit && crate::standard::supports_content(standard.bundle.edition())
    {
        let (producer, digest) = content_producer_binding();
        dependencies.push(
            ProjectionDependency::new(producer, digest)
                .map_err(|error| AuditError::AffectedAnalysis(error.to_string().into()))?,
        );
    }
    if projection_uses_standard(kind) {
        dependencies.push(
            ProjectionDependency::new(
                format!(
                    "standard:{}@{}",
                    standard.bundle.id(),
                    standard.bundle.edition()
                ),
                standard.bundle.digest(),
            )
            .map_err(|error| AuditError::AffectedAnalysis(error.to_string().into()))?,
        );
    }
    dependencies.push(
        ProjectionDependency::new(
            "affected-analysis:dependency-semantics",
            format!(
                "sha256:{:x}",
                Sha256::digest(AFFECTED_ANALYSIS_VERSION.as_bytes())
            ),
        )
        .map_err(|error| AuditError::AffectedAnalysis(error.to_string().into()))?,
    );
    Ok(dependencies)
}

fn go_semantic_input_path(path: &str) -> bool {
    path.strip_suffix(".go").is_some() || go_manifest_input_path(path)
}

pub(crate) fn go_manifest_input_path(path: &str) -> bool {
    [
        "go.mod",
        "go.sum",
        "go.work",
        "go.work.sum",
        "vendor/modules.txt",
    ]
    .iter()
    .any(|name| path == *name || path.ends_with(&format!("/{name}")))
}

fn projection_uses_file(
    kind: ProjectionKind,
    path: &str,
    authority: crate::affected_analysis::AuthorityInputKind,
) -> bool {
    match kind {
        ProjectionKind::Psm => matches!(
            authority,
            crate::affected_analysis::AuthorityInputKind::Source
                | crate::affected_analysis::AuthorityInputKind::CargoAuthority
                | crate::affected_analysis::AuthorityInputKind::ProjectConfiguration
                | crate::affected_analysis::AuthorityInputKind::ModuleContract
        ),
        ProjectionKind::SourceArtifacts => {
            is_native_artifact_path(path)
                || matches!(
                    authority,
                    crate::affected_analysis::AuthorityInputKind::Source
                        | crate::affected_analysis::AuthorityInputKind::CargoAuthority
                        | crate::affected_analysis::AuthorityInputKind::ProjectConfiguration
                        | crate::affected_analysis::AuthorityInputKind::ModuleContract
                        | crate::affected_analysis::AuthorityInputKind::SourceResponsibility
                )
        }
        ProjectionKind::Semantic => matches!(
            authority,
            crate::affected_analysis::AuthorityInputKind::Source
                | crate::affected_analysis::AuthorityInputKind::CargoAuthority
                | crate::affected_analysis::AuthorityInputKind::ProjectConfiguration
                | crate::affected_analysis::AuthorityInputKind::ModuleContract
                | crate::affected_analysis::AuthorityInputKind::FunctionContract
                | crate::affected_analysis::AuthorityInputKind::NativeFunctionContract
        ),
        ProjectionKind::StateEffect => matches!(
            authority,
            crate::affected_analysis::AuthorityInputKind::Source
                | crate::affected_analysis::AuthorityInputKind::CargoAuthority
                | crate::affected_analysis::AuthorityInputKind::ProjectConfiguration
                | crate::affected_analysis::AuthorityInputKind::ModuleContract
                | crate::affected_analysis::AuthorityInputKind::FunctionContract
                | crate::affected_analysis::AuthorityInputKind::NativeFunctionContract
                | crate::affected_analysis::AuthorityInputKind::StateContract
                | crate::affected_analysis::AuthorityInputKind::EffectSummary
        ),
        ProjectionKind::SemanticConformance => matches!(
            authority,
            crate::affected_analysis::AuthorityInputKind::Source
                | crate::affected_analysis::AuthorityInputKind::CargoAuthority
                | crate::affected_analysis::AuthorityInputKind::ProjectConfiguration
                | crate::affected_analysis::AuthorityInputKind::ModuleContract
                | crate::affected_analysis::AuthorityInputKind::FunctionContract
                | crate::affected_analysis::AuthorityInputKind::NativeFunctionContract
                | crate::affected_analysis::AuthorityInputKind::StateContract
                | crate::affected_analysis::AuthorityInputKind::EffectSummary
        ),
        ProjectionKind::InformationFlow => matches!(
            authority,
            crate::affected_analysis::AuthorityInputKind::Source
                | crate::affected_analysis::AuthorityInputKind::CargoAuthority
                | crate::affected_analysis::AuthorityInputKind::ProjectConfiguration
                | crate::affected_analysis::AuthorityInputKind::ModuleContract
                | crate::affected_analysis::AuthorityInputKind::FunctionContract
                | crate::affected_analysis::AuthorityInputKind::NativeFunctionContract
                | crate::affected_analysis::AuthorityInputKind::StateContract
                | crate::affected_analysis::AuthorityInputKind::EffectSummary
                | crate::affected_analysis::AuthorityInputKind::InformationFlowPolicy
        ),
        ProjectionKind::Environmental => !matches!(
            authority,
            crate::affected_analysis::AuthorityInputKind::FindingGovernance
                | crate::affected_analysis::AuthorityInputKind::SourceResponsibility
        ),
        ProjectionKind::Ccg | ProjectionKind::Bfg => matches!(
            authority,
            crate::affected_analysis::AuthorityInputKind::ModuleContract
                | crate::affected_analysis::AuthorityInputKind::ProjectConfiguration
                | crate::affected_analysis::AuthorityInputKind::Source
        ),
        ProjectionKind::References => !matches!(
            authority,
            crate::affected_analysis::AuthorityInputKind::FindingGovernance
        ),
        ProjectionKind::RealizedBfg => !matches!(
            authority,
            crate::affected_analysis::AuthorityInputKind::FindingGovernance
                | crate::affected_analysis::AuthorityInputKind::SourceResponsibility
        ),
        ProjectionKind::Audit => true,
    }
}
fn projection_file_digest(
    kind: ProjectionKind,
    path: &str,
    bytes: &[u8],
) -> Result<Option<String>, AuditError> {
    if go_semantic_input_path(path)
        && matches!(
            kind,
            ProjectionKind::Psm
                | ProjectionKind::Semantic
                | ProjectionKind::StateEffect
                | ProjectionKind::SemanticConformance
                | ProjectionKind::InformationFlow
                | ProjectionKind::Environmental
                | ProjectionKind::RealizedBfg
        )
    {
        return Ok(Some(format!("sha256:{:x}", Sha256::digest(bytes))));
    }
    if kind == ProjectionKind::Psm {
        return crate::program_semantics::program_input_descriptor(path, bytes)
            .map(|descriptor| serialized_digest(&descriptor))
            .transpose();
    }
    let authority = crate::affected_analysis::classify_authority_path(path);
    if !projection_uses_file(kind, path, authority) {
        return Ok(None);
    }
    let digest = if authority == crate::affected_analysis::AuthorityInputKind::ModuleContract
        && !matches!(
            kind,
            ProjectionKind::SemanticConformance | ProjectionKind::Audit
        ) {
        structural_module_contract_digest(path, bytes)?
    } else {
        format!("sha256:{:x}", Sha256::digest(bytes))
    };
    Ok(Some(digest))
}

fn structural_module_contract_digest(path: &str, bytes: &[u8]) -> Result<String, AuditError> {
    if crate::wire::reject_duplicate_json_keys_bytes(bytes).is_err() {
        return Ok(format!("sha256:{:x}", Sha256::digest(bytes)));
    }
    let Ok(value) = serde_json::from_slice::<Value>(bytes) else {
        return Ok(format!("sha256:{:x}", Sha256::digest(bytes)));
    };
    if value.get("file_responsibilities").is_some() {
        return Ok(format!("sha256:{:x}", Sha256::digest(bytes)));
    }
    let identity = serde_json::json!({
        "path": path,
        "schema": value.get("$schema"),
        "schema_version": value.get("schema_version"),
        "id": value.get("id"),
    });
    let bytes = serde_json::to_vec(&identity).map_err(|source| {
        AuditError::AffectedAnalysis(
            format!("cannot serialize Module Contract dependency `{path}`: {source}").into(),
        )
    })?;
    Ok(format!("sha256:{:x}", Sha256::digest(bytes)))
}

fn projection_dependency_digest(
    observed_files: &BTreeMap<String, Vec<u8>>,
    standard: &LoadedStandard,
    kind: ProjectionKind,
) -> Result<String, AuditError> {
    let dependencies = projection_dependencies_from_files(observed_files, standard, kind)?;
    let bytes = serde_json::to_vec(&dependencies).map_err(|source| {
        AuditError::AffectedAnalysis(
            format!(
                "cannot serialize {} semantic dependencies: {source}",
                kind.as_str()
            )
            .into(),
        )
    })?;
    Ok(format!("sha256:{:x}", Sha256::digest(bytes)))
}

const fn projection_uses_standard(kind: ProjectionKind) -> bool {
    !matches!(kind, ProjectionKind::Psm | ProjectionKind::SourceArtifacts)
}

fn prepare_analysis(root: &Path) -> Result<PreparedAnalysis, AuditError> {
    prepare_analysis_with_tests(root, &[])
}

fn prepare_analysis_with_tests(
    root: &Path,
    selected_tests: &[CcgObservedTestFact],
) -> Result<PreparedAnalysis, AuditError> {
    let (project, observation, observed_files) = capture_resident_source(root, None)?;
    prepare_analysis_from_observed(project, observation, observed_files, Some(selected_tests))
}

/// Prepares only existing source, authority and CCG/reference products for inspection.
/// This explicit cold-load boundary performs no program semantic evaluation.
pub(crate) fn prepare_query_input(
    root: &Path,
    max_source_bytes: usize,
    max_files: usize,
) -> Result<crate::query::QueryInput, AuditError> {
    let (view, _) = observe_resident_source_bounded(root, max_source_bytes, max_files)?;
    let source_ref = certification_source_digest(&view);
    let prepared = match prepare_analysis_from_view(view) {
        Ok(prepared) => prepared,
        Err(error) => {
            let mut input = crate::query::QueryInput::empty(source_ref);
            input.diagnostics =
                serde_json::json!({"input_validity":"INVALID","detail":error.to_string()});
            input.limitations.push(
                "Current authority could not be prepared; no favorable result is inferred.".into(),
            );
            return Ok(input);
        }
    };
    let mut input = crate::query::QueryInput::empty(source_ref);
    input.observed_file_digests = prepared
        .observation
        .files()
        .iter()
        .map(|file| (file.path().to_owned(), file.sha256().to_owned()))
        .collect();
    input.ccg = prepared.ccg().cloned();
    if let Some(ccg) = prepared.ccg() {
        input.references = Some(
            snapshot_references(
                ccg,
                &prepared.observed_files,
                prepared.standard.bundle.edition(),
                &prepared.native_source_ownerships,
            )
            .map_err(AuditError::ReferenceResolution)?
            .index()
            .clone(),
        );
    }
    input.availability["actual_profiles"] = serde_json::json!(prepared.profiles.references());
    input.availability["actual_module_profile_overrides"] = serde_json::json!(prepared.profiles.module_overrides().iter().map(|(module,selection)|serde_json::json!({"module":module,"profiles":selection.references()})).collect::<Vec<_>>());
    input.diagnostics = serde_json::json!({"configuration":prepared.project_state,"configuration_detail":prepared.project_detail,"input_validity":if input.ccg.is_some() {"VALID_AUTHORITY"} else {"UNAVAILABLE"},"source_files":prepared.observed_files.len(),"source_bytes":prepared.observed_files.values().map(Vec::len).sum::<usize>(),"cold_load_work":"Source observation, existing authority/CCG/reference preparation only. No semantic analysis, verification execution, cache writes or repairs."});
    input.diagnostics["toolchain"] = query_toolchain_inputs(&prepared.observed_files);
    input.standard = Some(prepared.standard.bundle);
    Ok(input)
}

fn prepare_analysis_from_view(view: SourceView) -> Result<PreparedAnalysis, AuditError> {
    prepare_view_with_tests(view, Some(&[]))
}

fn prepare_view_with_tests(
    view: SourceView,
    selected_tests: Option<&[CcgObservedTestFact]>,
) -> Result<PreparedAnalysis, AuditError> {
    validate_control_source_paths(&view)?;
    let project = project_authority_from_view(&view)?;
    let observation = RepositoryObservation::from_source_view(&view, &project.observation_policy)
        .map_err(AuditError::ObservationPolicy)?;
    let observed_files = if observation.files().len() == view.len() {
        view
    } else {
        SourceView::from_bytes(
            observation
                .files()
                .iter()
                .map(|file| (file.path().to_owned(), view[file.path()].clone())),
        )
        .map_err(|error| AuditError::InputMismatch(error.to_string().into()))?
    };
    verify_project_view_binding(&project, &observed_files)?;
    prepare_analysis_from_observed(project, observation, observed_files, selected_tests)
}

fn project_native_artifact_ownership(
    files: &SourceView,
    project: &LoadedProjectAuthority,
    physical_modules: &[ModuleTerritory],
    known_modules: &BTreeSet<String>,
    rust_ownership: &SourceOwnershipResolution,
) -> (Vec<SourceOwnership>, Vec<SourceOwnershipDiagnostic>) {
    let mut diagnostics = rust_ownership.diagnostics().to_vec();
    let logical_modules = project
        .configuration
        .as_ref()
        .map_or(&[][..], ProjectConfiguration::logical_modules);
    if project.state != ProjectGovernanceState::Declared {
        return (Vec::new(), diagnostics);
    }
    let selected = resolve_selected_native_source_ownership(
        files
            .keys()
            .map(String::as_str)
            .filter(|path| is_native_artifact_path(path)),
        physical_modules,
        logical_modules,
        known_modules,
    );
    diagnostics.extend_from_slice(selected.diagnostics());
    diagnostics.sort();
    diagnostics.dedup();
    (selected.ownerships().to_vec(), diagnostics)
}

// Compose declarations before resolving ownership. Execution eligibility
// remains local to the exact native suite and its inventory digest.
fn compose_test_declarations(
    rust_tests: &[RustTestObservation],
    selected_tests: &[CcgObservedTestFact],
) -> Result<Vec<CcgObservedTestFact>, AuditError> {
    let mut facts = rust_tests
        .iter()
        .filter_map(RustTestObservation::governed_fact)
        .map(|fact| CcgObservedTestFact::from(&fact))
        .collect::<Vec<_>>();
    // Preserve existing single-language order and evidence identities.
    if selected_tests.is_empty() {
        return Ok(facts);
    }
    if facts.is_empty() {
        return Ok(selected_tests.to_vec());
    }
    facts.extend_from_slice(selected_tests);
    facts.sort();
    for pair in facts.windows(2) {
        if pair[0].id() == pair[1].id() {
            return Err(AuditError::InputMismatch(
                format!(
                    "ambiguous Test identity {} at {} and {}",
                    pair[0].id(),
                    pair[0].path(),
                    pair[1].path()
                )
                .into(),
            ));
        }
    }
    Ok(facts)
}

fn prepare_analysis_from_observed(
    project: LoadedProjectAuthority,
    observation: RepositoryObservation,
    observed_files: SourceView,
    selected_tests: Option<&[CcgObservedTestFact]>,
) -> Result<PreparedAnalysis, AuditError> {
    let source_manifest =
        SourceManifest::from_observation(&observation, &project.observation_policy)
            .map_err(|error| AuditError::InputMismatch(error.to_string().into()))?;
    let standard = load_standard(
        &observed_files,
        project.state == ProjectGovernanceState::Declared,
    )?;
    let rust_tests = observe_observed_rust_tests(
        observed_files
            .iter()
            .map(|(path, bytes)| (path.as_str(), bytes.as_slice())),
    )
    .map_err(AuditError::RustAnalyzer)?;
    // None is reserved for discovery. The CCG records unsupported test
    // resolution until real declarations from all selected sources are bound.
    let observed_test_facts = selected_tests
        .map(|tests| compose_test_declarations(&rust_tests, tests))
        .transpose()?;
    let logical_contracts = project
        .configuration
        .as_ref()
        .map(|config| {
            logical_contract_sources(config, observed_test_facts.as_deref().unwrap_or_default())
        })
        .unwrap_or_default();
    let ccg_compilation = compile_contract_coherency_graph_with_logical_modules(
        &observed_files,
        &ContractStandardIndex::from_bundle(&standard.bundle),
        observed_test_facts.as_deref(),
        &logical_contracts,
    );
    let logical_ids = project
        .configuration
        .as_ref()
        .map(|project| {
            project
                .logical_modules()
                .iter()
                .map(|module| module.module().to_owned())
                .collect::<BTreeSet<_>>()
        })
        .unwrap_or_default();
    let modules = ccg_compilation.graph().map_or_else(Vec::new, |ccg| {
        ccg.modules()
            .iter()
            .filter(|(id, _)| !logical_ids.contains(*id))
            .map(|(id, module)| ModuleTerritory::new(id, module.path()))
            .collect()
    });
    let known_module_ids = ccg_compilation
        .graph()
        .map(|ccg| ccg.modules().keys().cloned().collect())
        .unwrap_or_default();
    let logical_modules = project
        .configuration
        .as_ref()
        .map_or(&[][..], ProjectConfiguration::logical_modules);
    let ownership_resolution = resolve_source_ownership_with_logical_modules(
        observed_files.keys().map(String::as_str),
        &modules,
        logical_modules,
        &known_module_ids,
    );
    let ownerships = ownership_resolution.ownerships().to_vec();
    let (native_source_ownerships, ownership_diagnostics) = project_native_artifact_ownership(
        &observed_files,
        &project,
        &modules,
        &known_module_ids,
        &ownership_resolution,
    );
    let module_ids = ccg_compilation
        .graph()
        .map(|ccg| ccg.modules().keys().cloned().collect::<BTreeSet<_>>())
        .unwrap_or_default();
    let profile_selection = project
        .configuration
        .as_ref()
        .and_then(ProjectConfiguration::profile_selection);
    let profiles = resolve_profiles(&standard.bundle, profile_selection.as_ref(), &module_ids)
        .map_err(AuditError::Profiles)?;
    let source_identity = certification_source_digest(&observed_files);
    Ok(PreparedAnalysis {
        observed_files,
        observation,
        observation_policy: project.observation_policy,
        source_manifest,
        source_identity,
        project_state: project.state,
        project_detail: project.detail,
        project_document: project.document,
        project_configuration: project.configuration,
        standard,
        rust_tests,
        ccg_compilation,
        ownerships,
        native_source_ownerships,
        ownership_diagnostics,
        profiles,
    })
}

/// Captures a fully revalidated actual source inventory without evaluating it.
/// Rejects oversized source inventories before allocating whole file buffers.
pub(crate) fn observe_resident_source_bounded(
    root: &Path,
    max_source_bytes: usize,
    max_files: usize,
) -> Result<(SourceView, SourceManifest), AuditError> {
    let (project, observation, files) =
        capture_resident_source(root, Some((max_source_bytes, max_files)))?;
    let manifest = SourceManifest::from_observation(&observation, &project.observation_policy)
        .map_err(|error| AuditError::InputMismatch(error.to_string().into()))?;
    Ok((files, manifest))
}

fn capture_resident_source(
    root: &Path,
    limits: Option<(usize, usize)>,
) -> Result<(LoadedProjectAuthority, RepositoryObservation, SourceView), AuditError> {
    crate::heavy_admission::assert_no_incomplete_migration(root)
        .map_err(|e| AuditError::InputMismatch(e.to_string().into()))?;
    let bootstrap = load_project_authority(root, limits)?;
    let observation = if let Some((max_source_bytes, max_files)) = limits {
        let observation_limits = ObservationLimits {
            max_files,
            max_entries: max_files,
            max_source_bytes: u64::try_from(max_source_bytes).unwrap_or(u64::MAX),
            max_path_bytes: max_files
                .checked_mul(512)
                .ok_or_else(|| AuditError::InputMismatch("path inventory quota overflow".into()))?,
        };
        observe_repository_stably_bounded(root, &bootstrap.observation_policy, &observation_limits)
    } else {
        observe_repository_stably(root, &bootstrap.observation_policy)
    }
    .map_err(AuditError::Snapshot)?;
    if let Some((max_source_bytes, max_files)) = limits {
        let source_bytes = observation.files().iter().try_fold(0_u64, |sum, file| {
            sum.checked_add(file.size())
                .ok_or_else(|| AuditError::InputMismatch("source byte count overflow".into()))
        })?;
        if source_bytes > u64::try_from(max_source_bytes).unwrap_or(u64::MAX)
            || observation.files().len() > max_files
        {
            return Err(AuditError::ResidentSourceLimit {
                source_bytes,
                file_count: observation.files().len(),
                max_source_bytes,
                max_files,
            });
        }
    }
    let files = SourceView::from_bytes(read_observed_files(root, &observation)?)
        .map_err(|error| AuditError::InputMismatch(error.to_string().into()))?;
    let project = project_authority_from_view(&files)?;
    if bootstrap.state != project.state
        || bootstrap.detail != project.detail
        || bootstrap.observation_policy != project.observation_policy
        || bootstrap.document.as_ref().map(|document| &document.bytes)
            != project.document.as_ref().map(|document| &document.bytes)
    {
        return Err(AuditError::InputMismatch(PROJECT_CONFIGURATION_PATH.into()));
    }
    verify_project_view_binding(&project, &files)?;
    crate::heavy_admission::assert_no_incomplete_migration(root)
        .map_err(|e| AuditError::InputMismatch(e.to_string().into()))?;
    Ok((project, observation, files))
}

fn verify_project_view_binding(
    project: &LoadedProjectAuthority,
    files: &SourceView,
) -> Result<(), AuditError> {
    if let Some(document) = &project.document
        && files.bytes(&document.path) != Some(document.bytes.as_slice())
    {
        return Err(AuditError::InputMismatch(document.path.clone().into()));
    }
    Ok(())
}

fn project_authority_from_view(files: &SourceView) -> Result<LoadedProjectAuthority, AuditError> {
    let fallback_policy = || {
        ObservationPolicy::new(
            [".git", EVIDENCE_ROOT]
                .into_iter()
                .chain(ControlLayout::standard().migration_record_roots()),
        )
        .map_err(AuditError::ObservationPolicy)
    };
    if files.contains_key(LEGACY_PROJECT_CONFIGURATION_PATH) {
        return Ok(LoadedProjectAuthority {
            state: ProjectGovernanceState::Invalid,
            detail: Some(if files.contains_key(PROJECT_CONFIGURATION_PATH) {
                "dual project configuration authority is invalid".into()
            } else {
                format!(
                    "{LEGACY_PROJECT_CONFIGURATION_PATH} requires explicit migration to {PROJECT_CONFIGURATION_PATH}"
                )
            }),
            document: None,
            configuration: None,
            observation_policy: fallback_policy()?,
        });
    }
    let Some(bytes) = files.get(PROJECT_CONFIGURATION_PATH) else {
        return Ok(LoadedProjectAuthority {
            state: ProjectGovernanceState::Absent,
            detail: Some(format!("{PROJECT_CONFIGURATION_PATH} is absent")),
            document: None,
            configuration: None,
            observation_policy: fallback_policy()?,
        });
    };
    let document = LoadedDocument {
        path: PROJECT_CONFIGURATION_PATH.into(),
        bytes: bytes.clone(),
    };
    match document
        .source()
        .map_err(|error| error.to_string())
        .and_then(|source| {
            ProjectConfiguration::from_json_str(source).map_err(|error| error.to_string())
        }) {
        Ok(configuration) => Ok(LoadedProjectAuthority {
            state: ProjectGovernanceState::Declared,
            detail: None,
            document: Some(document),
            observation_policy: control_observation_policy(&configuration)?,
            configuration: Some(configuration),
        }),
        Err(detail) => Ok(LoadedProjectAuthority {
            state: ProjectGovernanceState::Invalid,
            detail: Some(detail),
            document: Some(document),
            configuration: None,
            observation_policy: fallback_policy()?,
        }),
    }
}

fn validate_control_source_paths(files: &SourceView) -> Result<(), AuditError> {
    let layout = ControlLayout::standard();
    for path in files.keys() {
        let root_name = path.split('/').next().unwrap_or(path);
        if root_name.eq_ignore_ascii_case("__fortress") && root_name != "__fortress" {
            return Err(AuditError::ProjectAuthority(
                format!("control root `{root_name}` must use exact spelling `__fortress`").into(),
            ));
        }
        if root_name != "__fortress" {
            continue;
        }
        if layout
            .resolve(path)
            .is_none_or(|entry| entry.role() == ControlRole::Unrecognized)
        {
            return Err(AuditError::ProjectAuthority(
                format!("unregistered control file `{path}`").into(),
            ));
        }
        let mut directory = path.rsplit_once('/').map(|(parent, _)| parent);
        while let Some(parent) = directory {
            if !layout.allows_directory(parent) {
                return Err(AuditError::ProjectAuthority(
                    format!("unregistered control directory `{parent}`").into(),
                ));
            }
            directory = parent.rsplit_once('/').map(|(ancestor, _)| ancestor);
        }
    }
    Ok(())
}

fn load_project_authority(
    root: &Path,
    limits: Option<(usize, usize)>,
) -> Result<LoadedProjectAuthority, AuditError> {
    validate_control_namespace(root, limits)?;
    let project_path = root.join(PROJECT_CONFIGURATION_PATH);
    let legacy_path = root.join(LEGACY_PROJECT_CONFIGURATION_PATH);
    let current_exists = project_path.is_file();
    let legacy_exists = legacy_path.is_file();
    let fallback_policy = || {
        ObservationPolicy::new(
            [".git", EVIDENCE_ROOT]
                .into_iter()
                .chain(ControlLayout::standard().migration_record_roots()),
        )
        .map_err(AuditError::ObservationPolicy)
    };
    if legacy_exists {
        return Ok(LoadedProjectAuthority {
            state: ProjectGovernanceState::Invalid,
            detail: Some(if current_exists {
                "dual project configuration authority is invalid".into()
            } else {
                format!(
                    "{LEGACY_PROJECT_CONFIGURATION_PATH} requires explicit migration to {PROJECT_CONFIGURATION_PATH}"
                )
            }),
            document: None,
            configuration: None,
            observation_policy: fallback_policy()?,
        });
    }
    let read = read_project_authority(&project_path, limits)?;
    match read {
        Ok(bytes) => {
            let document = LoadedDocument {
                path: PROJECT_CONFIGURATION_PATH.into(),
                bytes,
            };
            match document
                .source()
                .map_err(|error| error.to_string())
                .and_then(|source| {
                    ProjectConfiguration::from_json_str(source).map_err(|error| error.to_string())
                }) {
                Ok(configuration) => Ok(LoadedProjectAuthority {
                    state: ProjectGovernanceState::Declared,
                    detail: None,
                    document: Some(document),
                    observation_policy: control_observation_policy(&configuration)?,
                    configuration: Some(configuration),
                }),
                Err(detail) => Ok(LoadedProjectAuthority {
                    state: ProjectGovernanceState::Invalid,
                    detail: Some(detail),
                    document: Some(document),
                    configuration: None,
                    observation_policy: fallback_policy()?,
                }),
            }
        }
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => {
            Ok(LoadedProjectAuthority {
                state: ProjectGovernanceState::Absent,
                detail: Some(format!("{PROJECT_CONFIGURATION_PATH} is absent")),
                document: None,
                configuration: None,
                observation_policy: fallback_policy()?,
            })
        }
        Err(source) => Err(AuditError::Io {
            path: project_path,
            source,
        }),
    }
}

fn read_project_authority(
    project_path: &Path,
    limits: Option<(usize, usize)>,
) -> Result<std::io::Result<Vec<u8>>, AuditError> {
    let (max_source_bytes, max_files) = limits.unwrap_or((4 * 1024 * 1024, usize::MAX));
    let read = {
        match crate::observation::physical::open_regular(project_path) {
            Ok(mut input) => {
                let before = input.metadata().map_err(|source| AuditError::Io {
                    path: project_path.to_path_buf(),
                    source,
                })?;
                let size = input
                    .metadata()
                    .map_err(|source| AuditError::Io {
                        path: project_path.to_path_buf(),
                        source,
                    })?
                    .len();
                let maximum = u64::try_from(max_source_bytes).unwrap_or(u64::MAX);
                if size > maximum || max_files == 0 {
                    return Err(AuditError::ResidentSourceLimit {
                        source_bytes: size,
                        file_count: 1,
                        max_source_bytes,
                        max_files,
                    });
                }
                let mut bytes = Vec::new();
                (&mut input)
                    .take(maximum.saturating_add(1))
                    .read_to_end(&mut bytes)
                    .map_err(|source| AuditError::Io {
                        path: project_path.to_path_buf(),
                        source,
                    })?;
                if bytes.len() > max_source_bytes {
                    return Err(AuditError::ResidentSourceLimit {
                        source_bytes: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
                        file_count: 1,
                        max_source_bytes,
                        max_files,
                    });
                }
                crate::observation::physical::verify_regular(project_path, &input, &before)
                    .map_err(|source| AuditError::Io {
                        path: project_path.to_path_buf(),
                        source,
                    })?;
                Ok(bytes)
            }
            Err(source) => Err(source),
        }
    };
    Ok(read)
}

fn control_observation_policy(
    configuration: &ProjectConfiguration,
) -> Result<ObservationPolicy, AuditError> {
    ObservationPolicy::new(
        configuration
            .observation_exclusions()
            .iter()
            .cloned()
            .chain([EVIDENCE_ROOT.to_owned()])
            .chain(
                ControlLayout::standard()
                    .migration_record_roots()
                    .into_iter()
                    .map(str::to_owned),
            ),
    )
    .map_err(AuditError::ObservationPolicy)
}

fn ordinary_control_entry(path: &Path, metadata: &fs::Metadata) -> bool {
    !metadata.file_type().is_symlink()
        && crate::heavy_admission::native_object_identity(path).is_ok()
}

fn validate_control_namespace(
    root: &Path,
    limits: Option<(usize, usize)>,
) -> Result<(), AuditError> {
    let mut observed_entries = 0_usize;
    let mut admit_entry = || {
        observed_entries = observed_entries
            .checked_add(1)
            .ok_or_else(|| AuditError::InputMismatch("control entry count overflow".into()))?;
        if let Some((max_source_bytes, max_files)) = limits
            && observed_entries > max_files
        {
            return Err(AuditError::ResidentSourceLimit {
                source_bytes: 0,
                file_count: observed_entries,
                max_source_bytes,
                max_files,
            });
        }
        Ok(())
    };
    for entry in fs::read_dir(root).map_err(|source| AuditError::Io {
        path: root.to_path_buf(),
        source,
    })? {
        let entry = entry.map_err(|source| AuditError::Io {
            path: root.to_path_buf(),
            source,
        })?;
        admit_entry()?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.eq_ignore_ascii_case("__fortress") && name != "__fortress" {
            return Err(AuditError::ProjectAuthority(
                format!("control root `{name}` must use exact spelling `__fortress`").into(),
            ));
        }
    }
    let control_root = root.join("__fortress");
    let Ok(metadata) = fs::symlink_metadata(&control_root) else {
        return Ok(());
    };
    if !metadata.is_dir() || !ordinary_control_entry(&control_root, &metadata) {
        return Err(AuditError::ProjectAuthority(
            "control root must be one ordinary root directory".into(),
        ));
    }
    let layout = ControlLayout::standard();
    let mut pending = vec![control_root];
    while let Some(directory) = pending.pop() {
        let entries = fs::read_dir(&directory).map_err(|source| AuditError::Io {
            path: directory.clone(),
            source,
        })?;
        for entry in entries {
            let entry = entry.map_err(|source| AuditError::Io {
                path: directory.clone(),
                source,
            })?;
            admit_entry()?;
            let path = entry.path();
            let metadata = fs::symlink_metadata(&path).map_err(|source| AuditError::Io {
                path: path.clone(),
                source,
            })?;
            let relative = path
                .strip_prefix(root)
                .map_err(|_| {
                    AuditError::ProjectAuthority("control path escaped repository".into())
                })?
                .to_string_lossy()
                .replace('\\', "/");
            if !ordinary_control_entry(&path, &metadata) {
                return Err(AuditError::ProjectAuthority(
                    format!("control entry `{relative}` cannot be a symbolic link, reparse point, or lack an ordinary native identity").into(),
                ));
            }
            if metadata.is_dir() {
                if !layout.allows_directory(&relative) {
                    return Err(AuditError::ProjectAuthority(
                        format!("unregistered control directory `{relative}`").into(),
                    ));
                }
                pending.push(path);
            } else if metadata.is_file() {
                if layout
                    .resolve(&relative)
                    .is_none_or(|entry| entry.role() == ControlRole::Unrecognized)
                {
                    return Err(AuditError::ProjectAuthority(
                        format!("unregistered control file `{relative}`").into(),
                    ));
                }
            } else {
                return Err(AuditError::ProjectAuthority(
                    format!("unsupported control entry `{relative}`").into(),
                ));
            }
        }
    }
    Ok(())
}

fn logical_contract_sources(
    project: &ProjectConfiguration,
    tests: &[CcgObservedTestFact],
) -> Vec<LogicalModuleContractSource> {
    let logical = project.logical_modules();
    if logical.is_empty() {
        return Vec::new();
    }
    let ids = logical
        .iter()
        .map(|module| module.module().to_owned())
        .collect();
    let resolution = resolve_inventory_ownership_with_logical_modules(
        tests.iter().map(CcgObservedTestFact::path),
        &[],
        logical,
        &ids,
    );
    let mut paths = BTreeMap::<&str, BTreeSet<String>>::new();
    for ownership in resolution.ownerships() {
        paths
            .entry(ownership.owner())
            .or_default()
            .insert(ownership.source_path().into());
    }
    project
        .logical_modules()
        .iter()
        .map(|module| {
            LogicalModuleContractSource::with_directory_bindings(
                module.module(),
                module.contract(),
                module.parent(),
                module
                    .bindings()
                    .iter()
                    .filter(|binding| binding.kind() == SourcePathBindingKind::Directory)
                    .map(crate::project::SourcePathBinding::path),
            )
            .with_owned_test_paths(paths.remove(module.module()).unwrap_or_default())
        })
        .collect()
}

fn prepare_audit(root: &Path) -> Result<PreparedAudit, AuditError> {
    let analysis = prepare_analysis(root)?;
    prepare_audit_from_analysis(root, analysis)
}

fn read_finding_governance(
    observed_files: &BTreeMap<String, Vec<u8>>,
) -> Result<Option<FindingGovernanceDocument>, AuditError> {
    observed_files
        .get(FINDING_GOVERNANCE_PATH)
        .map(|bytes| {
            std::str::from_utf8(bytes)
                .map_err(|_| AuditError::NonUtf8(FINDING_GOVERNANCE_PATH.into()))
                .and_then(|source| {
                    FindingGovernanceDocument::from_json_str(source)
                        .map_err(AuditError::FindingGovernance)
                })
        })
        .transpose()
}
fn prepare_audit_from_analysis(
    _root: &Path,
    analysis: PreparedAnalysis,
) -> Result<PreparedAudit, AuditError> {
    let project_document = analysis.project_document.ok_or_else(|| {
        AuditError::ProjectAuthority(
            analysis
                .project_detail
                .unwrap_or_else(|| "project authority is absent".into())
                .into(),
        )
    })?;
    let project = ProjectConfiguration::from_json_str(project_document.source()?)
        .map_err(AuditError::Project)?;
    let policy = control_observation_policy(&project)?;
    let observed_files = analysis.observed_files;
    let ownerships = analysis.ownerships;
    let native_source_ownerships = analysis.native_source_ownerships;
    let profiles = analysis.profiles;
    let standard = analysis.standard;
    let rust_test_observations = analysis.rust_tests;
    let rust_tests = rust_test_observations
        .iter()
        .filter_map(RustTestObservation::governed_fact)
        .collect::<Vec<_>>();
    let ccg_compilation = analysis.ccg_compilation;
    let ccg = ccg_compilation.graph().ok_or_else(|| {
        AuditError::ContractState(
            ccg_compilation
                .violations()
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("; ")
                .into(),
        )
    })?;
    let contract_documents = contract_documents(&observed_files);
    let documents = SnapshotDocuments::new(
        &standard.manifest.path,
        &standard.manifest.bytes,
        standard
            .rules
            .iter()
            .map(|document| (document.path.as_str(), document.bytes.as_slice())),
        &project_document.bytes,
        contract_documents
            .iter()
            .map(|document| (document.path.as_str(), document.bytes.as_slice())),
    );
    if policy != analysis.observation_policy {
        return Err(AuditError::InputMismatch(PROJECT_CONFIGURATION_PATH.into()));
    }
    let snapshot = build_repository_snapshot_from_observation(
        &analysis.observation,
        &policy,
        ccg,
        &standard.bundle,
        &documents,
    )
    .map_err(AuditError::Snapshot)?;
    verify_loaded_inputs(
        &snapshot,
        std::iter::once(&project_document).chain(contract_documents.iter()),
    )?;
    if standard.subject_bound {
        verify_loaded_inputs(
            &snapshot,
            std::iter::once(&standard.manifest).chain(standard.rules.iter()),
        )?;
    }
    verify_observed_files(&snapshot, &observed_files)?;
    let finding_governance = read_finding_governance(&observed_files)?;
    Ok(PreparedAudit {
        observed_files,
        standard,
        rust_tests,
        rust_test_observations,
        ownerships,
        native_source_ownerships,
        ccg_compilation,
        snapshot,
        finding_governance,
        profiles,
    })
}

fn contract_documents(files: &BTreeMap<String, Vec<u8>>) -> Vec<LoadedDocument> {
    files
        .iter()
        .filter(|(path, _)| path.as_str() == "contract.json" || path.ends_with("/contract.json"))
        .map(|(path, bytes)| LoadedDocument {
            path: path.clone(),
            bytes: bytes.clone(),
        })
        .collect()
}

fn evaluate_snapshot_rules(
    standard: &StandardBundle,
    snapshot: &RepositorySnapshot,
    ccg: &ContractCoherencyGraph,
    inputs: CompleteEvaluationInputs<'_>,
    profiles: &ResolvedProfiles,
) -> Result<crate::evaluation::SnapshotEvaluation, AuditError> {
    let paths: Vec<String> = snapshot
        .files()
        .iter()
        .map(|file| file.path().to_owned())
        .collect();
    let architecture = ArchitectureManifest::from_ccg(ccg, &paths);
    SnapshotRuleEngine::builtin()
        .evaluate_complete_with_profiles(standard, snapshot, &architecture, inputs, profiles)
        .map_err(AuditError::Evaluation)
}

fn implementation_input(
    snapshot: &RepositorySnapshot,
    files: &BTreeMap<String, Vec<u8>>,
    ownerships: &[SourceOwnership],
) -> Result<ImplementationObservationInput, AuditError> {
    let by_path: BTreeMap<&str, &crate::observation::ObservedFile> = snapshot
        .files()
        .iter()
        .map(|file| (file.path(), file))
        .collect();
    let snapshot_files = files
        .iter()
        .map(|(path, bytes)| {
            let identity = by_path
                .get(path.as_str())
                .ok_or_else(|| AuditError::InputMismatch(path.clone().into()))?;
            Ok(SnapshotBoundFile::new(
                path,
                identity.size(),
                identity.sha256(),
                bytes.clone(),
            ))
        })
        .collect::<Result<Vec<_>, AuditError>>()?;
    Ok(ImplementationObservationInput::new_with_ownership(
        snapshot.snapshot_fingerprint(),
        snapshot_files,
        ownerships.to_vec(),
    ))
}

fn reconcile_repository_implementation(
    snapshot: &RepositorySnapshot,
    ccg: &ContractCoherencyGraph,
    files: &BTreeMap<String, Vec<u8>>,
    ownerships: &[SourceOwnership],
    standard_edition: &str,
    include_observation: bool,
    go_implementation: Option<&ObservedImplementation>,
) -> Result<(ObservedImplementation, ArchitectureRealization), AuditError> {
    let rust = if include_observation {
        let input = implementation_input(snapshot, files, ownerships)?;
        observe_rust_implementation(&input).map_err(AuditError::ImplementationObservation)?
    } else {
        crate::implementation_observation::ObservedImplementation::from_facts(
            snapshot.snapshot_fingerprint(),
            "fortress-ccg-intent-only",
            env!("CARGO_PKG_VERSION"),
            Vec::new(),
            Vec::new(),
        )
    };
    if go_implementation.is_some() && !include_observation {
        return Err(AuditError::InputMismatch(
            "Go implementation observation requires complete ordinary implementation input".into(),
        ));
    }
    let observed = merge_implementation_observations(snapshot, rust, go_implementation);
    let realization = reconcile_implementation(ccg, &observed, standard_edition)
        .map_err(EvaluationError::Finding)
        .map_err(AuditError::Evaluation)?;
    Ok((observed, realization))
}

fn merge_implementation_observations(
    snapshot: &RepositorySnapshot,
    rust: ObservedImplementation,
    go: Option<&ObservedImplementation>,
) -> ObservedImplementation {
    let Some(go) = go else { return rust };
    let mut facts = rust.observations().to_vec();
    facts.extend_from_slice(go.observations());
    let mut issues = rust.issues().to_vec();
    issues.extend_from_slice(go.issues());
    ObservedImplementation::from_facts(
        snapshot.snapshot_fingerprint(),
        "fortress-rust-go-implementation-observer",
        "0.1.0",
        facts,
        issues,
    )
}

fn source_ownership_counts(
    rust_ownerships: &[SourceOwnership],
    native_ownerships: &[SourceOwnership],
) -> (usize, usize) {
    let declared_rust = rust_ownerships
        .iter()
        .filter(|ownership| ownership.authority() == SourceOwnershipAuthority::DeclaredModule)
        .count();
    (
        declared_rust + native_ownerships.len(),
        rust_ownerships.len() - declared_rust,
    )
}

fn result_from_evaluation(
    prepared: &PreparedAudit,
    evaluation: &crate::evaluation::SnapshotEvaluation,
    architecture_diagnostics: &crate::architecture_diagnostics::ArchitectureDiagnostics,
    unsupported_analysis: Vec<String>,
) -> Result<AuditResult, AuditError> {
    let snapshot = &prepared.snapshot;
    let standard_id = prepared.standard.bundle.id();
    let (declared_source_owners, analysis_source_owners) =
        source_ownership_counts(&prepared.ownerships, &prepared.native_source_ownerships);
    let summary = AuditSummary {
        rules_evaluated: evaluation.evaluated_count(),
        passed: evaluation.passed_count(),
        failed: evaluation.failed_count(),
        unsupported: evaluation.unsupported_count(),
        not_applicable: evaluation.not_applicable_count(),
    };
    let finding_governance = evaluate_finding_governance(
        evaluation.findings(),
        prepared.finding_governance.as_ref(),
        standard_id,
        snapshot.standard_edition(),
    )
    .map_err(AuditError::FindingGovernance)?;
    Ok(AuditResult {
        schema_version: AUDIT_RESULT_SCHEMA_VERSION,
        project_id: Some(snapshot.project_id().into()),
        governance: AuditGovernance {
            project_authority: ProjectGovernanceState::Declared,
            standard_authority: "PROJECT_BOUND".into(),
            declared_source_owners,
            analysis_source_owners,
            observed_tests: prepared.rust_test_observations.len(),
            tests_missing_stable_id: prepared
                .rust_test_observations
                .iter()
                .filter(|test| !test.is_governed())
                .count(),
        },
        standard: AuditStandard {
            id: standard_id.into(),
            edition: snapshot.standard_edition().into(),
            status: snapshot.standard_status().into(),
        },
        snapshot_fingerprint: snapshot.snapshot_fingerprint().into(),
        repository_content_fingerprint: snapshot.repository_content_fingerprint().into(),
        outcome: if summary.failed == 0 {
            AuditOutcome::Pass
        } else {
            AuditOutcome::Fail
        },
        summary,
        finding_governance,
        rules: evaluation.rules().to_vec(),
        findings: evaluation.findings().to_vec(),
        diagnostics: architecture_diagnostics.diagnostics().to_vec(),
        unsupported_analysis,
        observation: None,
        evaluation_detail: None,
    })
}

#[derive(Deserialize)]
struct StandardManifestIndex {
    rules: Vec<String>,
}

#[derive(Clone)]
struct LoadedDocument {
    path: String,
    bytes: Vec<u8>,
}

#[derive(Clone)]
struct LoadedStandard {
    manifest: LoadedDocument,
    rules: Vec<LoadedDocument>,
    bundle: StandardBundle,
    subject_bound: bool,
}

impl LoadedDocument {
    fn source(&self) -> Result<&str, AuditError> {
        std::str::from_utf8(&self.bytes).map_err(|_| AuditError::NonUtf8(self.path.clone().into()))
    }
}

fn observed_document(
    files: &BTreeMap<String, Vec<u8>>,
    path: &str,
) -> Result<LoadedDocument, AuditError> {
    let bytes = files
        .get(path)
        .ok_or_else(|| AuditError::InputMismatch(path.into()))?;
    Ok(LoadedDocument {
        path: path.into(),
        bytes: bytes.clone(),
    })
}

fn read_observed_files(
    root: &Path,
    observation: &RepositoryObservation,
) -> Result<BTreeMap<String, Vec<u8>>, AuditError> {
    observation
        .files()
        .iter()
        .map(|file| {
            let document = read_observed_file(root, file)?;
            Ok((document.path, document.bytes))
        })
        .collect()
}

fn read_observed_file(root: &Path, file: &ObservedFile) -> Result<LoadedDocument, AuditError> {
    let absolute = root.join(file.path());
    let mut input =
        crate::observation::physical::open_regular(&absolute).map_err(|source| AuditError::Io {
            path: absolute.clone(),
            source,
        })?;
    let before = input.metadata().map_err(|source| AuditError::Io {
        path: absolute.clone(),
        source,
    })?;
    let mut bytes = Vec::new();
    (&mut input)
        .take(file.size().saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|source| AuditError::Io {
            path: absolute.clone(),
            source,
        })?;
    crate::observation::physical::verify_regular(&absolute, &input, &before).map_err(|source| {
        AuditError::Io {
            path: absolute,
            source,
        }
    })?;
    let document = LoadedDocument {
        path: file.path().into(),
        bytes,
    };
    let size = u64::try_from(document.bytes.len())
        .map_err(|_| AuditError::InputMismatch(file.path().into()))?;
    let digest = format!("sha256:{:x}", Sha256::digest(&document.bytes));
    if size != file.size() || digest != file.sha256() {
        return Err(AuditError::InputMismatch(file.path().into()));
    }
    Ok(document)
}

const INSTALLED_STANDARD_RULE_SOURCES: &[(&str, &str)] = &[
    (
        "engine/standard_registry/_data/std_id_rule.json",
        crate::standard::STD_ID_RULE_SOURCE,
    ),
    (
        "engine/architecture_evaluation/_data/dependency_rule.json",
        crate::architecture::DEPENDENCY_RULE_SOURCE,
    ),
    (
        "engine/architecture_evaluation/_data/realization_rule.json",
        crate::architecture_realization::REALIZATION_RULE_SOURCE,
    ),
    (
        "engine/architecture_evaluation/_data/semantic_conformance_rule.json",
        crate::semantic_conformance::SEMANTIC_CONFORMANCE_RULE_SOURCE,
    ),
    (
        "engine/behavioral_semantics/_data/behavior_flow_rule.json",
        crate::behavioral_semantics::BEHAVIOR_FLOW_RULE_SOURCE,
    ),
    (
        "engine/behavioral_realization/_data/behavior_realization_rule.json",
        crate::behavioral_realization::BEHAVIOR_REALIZATION_RULE_SOURCE,
    ),
    (
        "engine/behavioral_realization/_data/behavior_bypass_rule.json",
        crate::behavioral_realization::BEHAVIOR_BYPASS_RULE_SOURCE,
    ),
    (
        "engine/semantic_analysis/_data/program_domain_rule.json",
        crate::semantic_analysis::PROGRAM_DOMAIN_RULE_SOURCE,
    ),
    (
        "engine/state_effect_analysis/_data/program_state_rule.json",
        crate::state_effect_analysis::PROGRAM_STATE_RULE_SOURCE,
    ),
    (
        "engine/state_effect_analysis/_data/program_effect_rule.json",
        crate::state_effect_analysis::PROGRAM_EFFECT_RULE_SOURCE,
    ),
    (
        "engine/information_flow/_data/program_infoflow_rule.json",
        crate::information_flow::PROGRAM_INFOFLOW_RULE_SOURCE,
    ),
    (
        "engine/environmental_semantics/_data/program_environment_rule.json",
        crate::environmental_semantics::PROGRAM_ENVIRONMENT_RULE_SOURCE,
    ),
    (
        "engine/environmental_semantics/_data/program_retry_rule.json",
        crate::environmental_semantics::PROGRAM_RETRY_RULE_SOURCE,
    ),
    (
        "engine/environmental_semantics/_data/program_recovery_rule.json",
        crate::environmental_semantics::PROGRAM_RECOVERY_RULE_SOURCE,
    ),
    (
        "engine/snapshot_governance/_data/ownership_rule.json",
        crate::ownership::OWNERSHIP_RULE_SOURCE,
    ),
    (
        "engine/snapshot_governance/_data/traceability_rule.json",
        crate::traceability::TRACEABILITY_RULE_SOURCE,
    ),
    (
        "engine/snapshot_governance/_data/test_boundary_rule.json",
        crate::testing_boundary::TEST_BOUNDARY_RULE_SOURCE,
    ),
    (
        "engine/snapshot_governance/_data/module_rule.json",
        crate::placement::MODULE_RULE_SOURCE,
    ),
    (
        "engine/snapshot_governance/_data/documentation_rule.json",
        crate::documentation::DOCUMENTATION_RULE_SOURCE,
    ),
    (
        "engine/reference_resolution/_data/reference_rule.json",
        crate::reference_resolution::REFERENCE_RULE_SOURCE,
    ),
    (
        "engine/source_architecture/_data/source_profile_rule.json",
        crate::source_architecture::SOURCE_PROFILE_RULE_SOURCE,
    ),
    (
        "engine/source_architecture/_data/source_artifact_rule.json",
        crate::source_architecture::SOURCE_ARTIFACT_RULE_SOURCE,
    ),
    (
        "engine/snapshot_governance/_data/contract_rule.json",
        crate::contract::CONTRACT_RULE_SOURCE,
    ),
];

/// Reloads only the Standard documents from an existing canonical evaluation's source.
pub(crate) fn migration_standard(source: &SourceView) -> Result<StandardBundle, AuditError> {
    load_standard(source.files(), true).map(|standard| standard.bundle)
}

const CI_MANIFEST: &str = "engine/standard_registry/_data/standard_manifest_v6.json";
const DOCS_MANIFEST: &str = "engine/standard_registry/_data/standard_manifest_v5.json";
const CONTENT_MANIFEST: &str = "engine/standard_registry/_data/standard_manifest_v4.json";
const COMMAND_MANIFEST: &str = "engine/standard_registry/_data/standard_manifest_v3.json";
const DEFAULT_MANIFEST: &str = "engine/standard_registry/_data/standard_manifest.json";

fn selected_manifest(files: &BTreeMap<String, Vec<u8>>) -> Option<&'static str> {
    let source = std::str::from_utf8(files.get("contract.json")?).ok()?;
    let contract = crate::contract_coherency::ModuleContract::from_json_str(source).ok()?;
    let standard = contract.ecosystem()?.standard();
    match (standard.id(), standard.edition()) {
        ("STD-FORTRESS-ENGINEERING", crate::standard::CI_EDITION) => Some(CI_MANIFEST),
        ("STD-FORTRESS-ENGINEERING", crate::standard::DOCS_EDITION) => Some(DOCS_MANIFEST),
        ("STD-FORTRESS-ENGINEERING", crate::standard::CONTENT_EDITION) => Some(CONTENT_MANIFEST),
        ("STD-FORTRESS-ENGINEERING", "1.0.0-draft.3") => Some(COMMAND_MANIFEST),
        _ => None,
    }
}

pub(crate) fn installed_documentation_digest(edition: &str) -> Result<String, AuditError> {
    Ok(
        installed_edition(Some(if edition == crate::standard::CI_EDITION {
            CI_MANIFEST
        } else {
            DOCS_MANIFEST
        }))?
        .bundle
        .digest()
        .into(),
    )
}

fn installed_edition(selected: Option<&str>) -> Result<LoadedStandard, AuditError> {
    let mut sources = INSTALLED_STANDARD_RULE_SOURCES.to_vec();
    let (path, manifest_source) = if let Some(selected) = selected {
        for rule in &mut sources {
            if rule.0 == "engine/architecture_evaluation/_data/realization_rule.json" {
                *rule = (
                    "engine/architecture_evaluation/_data/realization_rule_v2.json",
                    crate::architecture_realization::COMMAND_REALIZATION_RULE_SOURCE,
                );
            } else if matches!(selected, DOCS_MANIFEST | CI_MANIFEST)
                && rule.0 == "engine/source_architecture/_data/source_artifact_rule.json"
            {
                *rule = (
                    "engine/source_architecture/_data/source_artifact_rule_v2.json",
                    crate::source_architecture::DOCS_ARTIFACT_RULE,
                );
            } else if matches!(selected, DOCS_MANIFEST | CI_MANIFEST)
                && rule.0 == "engine/reference_resolution/_data/reference_rule.json"
            {
                *rule = (
                    "engine/reference_resolution/_data/reference_rule_v2.json",
                    crate::reference_resolution::DOCS_REFERENCE_RULE,
                );
            } else if matches!(selected, DOCS_MANIFEST | CI_MANIFEST)
                && rule.0 == "engine/snapshot_governance/_data/contract_rule.json"
            {
                *rule = (
                    "engine/snapshot_governance/_data/contract_rule_v2.json",
                    include_str!("../_data/contract_rule_v2.json"),
                );
            } else if matches!(selected, DOCS_MANIFEST | CI_MANIFEST)
                && rule.0 == "engine/snapshot_governance/_data/documentation_rule.json"
            {
                *rule = (
                    "engine/snapshot_governance/_data/documentation_rule_v2.json",
                    include_str!("../_data/documentation_rule_v2.json"),
                );
            } else if selected == CI_MANIFEST
                && rule.0 == "engine/snapshot_governance/_data/module_rule.json"
            {
                *rule = (
                    "engine/snapshot_governance/_data/module_rule_v4.json",
                    include_str!("../_data/module_rule_v4.json"),
                );
            } else if selected == DOCS_MANIFEST
                && rule.0 == "engine/snapshot_governance/_data/module_rule.json"
            {
                *rule = (
                    "engine/snapshot_governance/_data/module_rule_v3.json",
                    include_str!("../_data/module_rule_v3.json"),
                );
            } else if selected == CONTENT_MANIFEST
                && rule.0 == "engine/snapshot_governance/_data/module_rule.json"
            {
                *rule = (
                    "engine/snapshot_governance/_data/module_rule_v2.json",
                    crate::placement::CONTENT_MODULE_RULE_SOURCE,
                );
            }
        }
        if selected == CI_MANIFEST {
            (CI_MANIFEST, crate::standard::CI_STANDARD_MANIFEST)
        } else if selected == DOCS_MANIFEST {
            (DOCS_MANIFEST, crate::standard::DOCS_STANDARD_MANIFEST)
        } else if selected == CONTENT_MANIFEST {
            (CONTENT_MANIFEST, crate::standard::CONTENT_STANDARD_MANIFEST)
        } else {
            (COMMAND_MANIFEST, crate::standard::COMMAND_STANDARD_MANIFEST)
        }
    } else {
        (DEFAULT_MANIFEST, installed_standard_manifest())
    };
    let manifest = LoadedDocument {
        path: path.into(),
        bytes: manifest_source.as_bytes().to_vec(),
    };
    let rules = sources
        .iter()
        .map(|(path, source)| LoadedDocument {
            path: (*path).into(),
            bytes: source.as_bytes().to_vec(),
        })
        .collect::<Vec<_>>();
    let bundle = StandardBundle::from_json_documents(manifest_source, &sources)
        .map_err(AuditError::Standard)?;
    Ok(LoadedStandard {
        manifest,
        rules,
        bundle,
        subject_bound: false,
    })
}

fn load_standard(
    observed_files: &BTreeMap<String, Vec<u8>>,
    subject_authority_enabled: bool,
) -> Result<LoadedStandard, AuditError> {
    let manifest_path = subject_authority_enabled
        .then(|| find_standard_manifest(observed_files))
        .transpose()?
        .flatten();
    let selected = subject_authority_enabled
        .then(|| selected_manifest(observed_files))
        .flatten();
    let manifest_path = match (manifest_path.as_deref(), selected) {
        (None | Some(DEFAULT_MANIFEST), Some(path)) if observed_files.contains_key(path) => {
            Some(path.to_owned())
        }
        _ => manifest_path,
    };
    let Some(manifest_path) = manifest_path else {
        return installed_edition(selected);
    };
    let manifest = observed_document(observed_files, &manifest_path)?;
    let manifest_source = manifest.source()?;
    crate::wire::reject_duplicate_json_keys(manifest_source)
        .map_err(AuditError::StandardManifestIndex)?;
    let index: StandardManifestIndex =
        serde_json::from_str(manifest_source).map_err(AuditError::StandardManifestIndex)?;
    let rules: Vec<LoadedDocument> = index
        .rules
        .iter()
        .map(|relative| observed_document(observed_files, relative))
        .collect::<Result<_, _>>()?;
    let sources: Vec<(&str, &str)> = rules
        .iter()
        .zip(&index.rules)
        .map(|(document, relative)| Ok((relative.as_str(), document.source()?)))
        .collect::<Result<_, AuditError>>()?;
    let bundle = StandardBundle::from_json_documents(manifest.source()?, &sources)
        .map_err(AuditError::Standard)?;
    Ok(LoadedStandard {
        manifest,
        rules,
        bundle,
        subject_bound: true,
    })
}

fn verify_observed_files(
    snapshot: &RepositorySnapshot,
    files: &BTreeMap<String, Vec<u8>>,
) -> Result<(), AuditError> {
    if snapshot.files().len() != files.len() {
        return Err(AuditError::InputMismatch(
            "stabilized repository inventory".into(),
        ));
    }
    for (path, bytes) in files {
        let digest = format!("sha256:{:x}", Sha256::digest(bytes));
        let size = u64::try_from(bytes.len())
            .map_err(|_| AuditError::InputMismatch(path.clone().into()))?;
        if !snapshot
            .files()
            .iter()
            .any(|file| file.path() == path && file.size() == size && file.sha256() == digest)
        {
            return Err(AuditError::InputMismatch(path.clone().into()));
        }
    }
    Ok(())
}

fn find_standard_manifest(files: &BTreeMap<String, Vec<u8>>) -> Result<Option<String>, AuditError> {
    let candidates: Vec<String> = files
        .keys()
        .filter(|path| {
            path.as_str() == "standard_manifest.json" || path.ends_with("/standard_manifest.json")
        })
        .cloned()
        .collect();
    match candidates.as_slice() {
        [path] => Ok(Some(path.clone())),
        [] => Ok(None),
        _ => Err(AuditError::StandardManifestDiscovery(
            format!(
                "multiple standard_manifest.json candidates exist: {}",
                candidates.join(", ")
            )
            .into(),
        )),
    }
}

fn verify_loaded_inputs<'a>(
    snapshot: &RepositorySnapshot,
    documents: impl IntoIterator<Item = &'a LoadedDocument>,
) -> Result<(), AuditError> {
    for document in documents {
        let digest = format!("sha256:{:x}", Sha256::digest(&document.bytes));
        let size = u64::try_from(document.bytes.len())
            .map_err(|_| AuditError::InputMismatch(document.path.clone().into()))?;
        let matches = snapshot.files().iter().any(|file| {
            file.path() == document.path && file.size() == size && file.sha256() == digest
        });
        if !matches {
            return Err(AuditError::InputMismatch(document.path.clone().into()));
        }
    }
    Ok(())
}

/// Explains why repository audit construction could not complete.
#[derive(Debug)]
pub enum AuditError {
    /// Stabilized source facts exceed the caller's operational capture limits.
    ResidentSourceLimit {
        /// Source bytes observed at capture preflight.
        source_bytes: u64,
        /// Source files observed at capture preflight.
        file_count: usize,
        /// Caller-authorized maximum source buffer bytes.
        max_source_bytes: usize,
        /// Caller-authorized maximum source file count.
        max_files: usize,
    },
    /// A required document could not be read.
    Io {
        /// Filesystem path used for the read.
        path: PathBuf,
        /// Underlying read failure.
        source: std::io::Error,
    },
    /// A required JSON document was not UTF-8.
    NonUtf8(Box<str>),
    /// Operational project configuration was invalid.
    Project(ProjectConfigurationLoadError),
    /// Selected governance or assurance profiles were invalid.
    Profiles(ProfileResolutionError),
    /// Required authored project authority was absent for governed evaluation.
    ProjectAuthority(Box<str>),
    /// The applicable standard manifest could not be discovered unambiguously.
    StandardManifestDiscovery(Box<str>),
    /// Standard manifest rule index was invalid JSON.
    StandardManifestIndex(serde_json::Error),
    /// Exact standard bundle was invalid.
    Standard(StandardLoadError),
    /// Contracts could not form the minimum resolved state needed for snapshot identity.
    ContractState(Box<str>),
    /// Observation exclusions were invalid.
    ObservationPolicy(ObservationError),
    /// Stabilized snapshot construction failed.
    Snapshot(SnapshotError),
    /// Loaded input bytes did not match the stabilized inventory.
    InputMismatch(Box<str>),
    /// Snapshot-bound Rust analysis failed.
    RustAnalyzer(RustAnalyzerError),
    /// Snapshot-bound implementation observation failed.
    ImplementationObservation(ImplementationObservationError),
    /// Snapshot-bound Program Semantic Model compilation failed.
    ProgramSemantics(ProgramSemanticError),
    /// Distributed Function Contract authority was invalid.
    FunctionContracts(FunctionContractError),
    /// Semantic Analysis result construction failed.
    SemanticAnalysis(SemanticAnalysisError),
    /// Distributed State Contract authority was invalid.
    StateContracts(StateContractError),
    /// State and Effect Analysis result construction failed.
    StateEffectAnalysis(StateEffectAnalysisError),
    /// Module semantic-conformance evaluation failed.
    SemanticConformance(SemanticConformanceError),
    /// Project information-flow policy authority was invalid.
    InformationFlowPolicy(InformationFlowPolicyError),
    /// Information Flow Analysis result construction failed.
    InformationFlowAnalysis(InformationFlowAnalysisError),
    /// Distributed Environment Contract authority was invalid.
    EnvironmentContracts(EnvironmentContractError),
    /// Environmental Analysis result construction failed.
    EnvironmentalAnalysis(EnvironmentalAnalysisError),
    /// Distributed Behavior Realization Contract authority was invalid.
    BehaviorRealizationContracts(BehaviorRealizationContractError),
    /// Realized BFG construction or finding normalization failed.
    BehavioralRealization(BehavioralRealizationError),
    /// Architecture diagnostic derivation failed.
    ArchitectureDiagnostics(ArchitectureDiagnosticError),
    /// Intended behavioral semantics could not compile or normalize.
    BehavioralSemantics(BehavioralSemanticsError),
    /// Snapshot-bound documentation and contract evaluation failed.
    Documentation(DocumentationEvaluationError),
    /// CCG-backed reference resolution failed.
    ReferenceResolution(ReferenceResolutionError),
    /// Source Artifact Model evaluation could not normalize a finding.
    SourceArchitecture(FindingError),
    /// Rule evaluation failed.
    Evaluation(EvaluationError),
    /// Finding lifecycle/baseline/exception authority was invalid.
    FindingGovernance(FindingGovernanceError),
    /// Certification evidence or profile construction failed.
    Certification(CertificationError),
    /// Affected dependency or incremental cache binding could not be constructed.
    AffectedAnalysis(Box<str>),
}

impl Display for AuditError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            limit @ Self::ResidentSourceLimit { .. } => fmt_source_limit(limit, formatter),
            Self::Io { path, source } => {
                write!(formatter, "failed to read {}: {source}", path.display())
            }
            Self::NonUtf8(path) => write!(formatter, "audit input `{path}` is not UTF-8"),
            Self::Project(error) => write!(formatter, "invalid project state: {error}"),
            Self::Profiles(error) => write!(formatter, "invalid profile selection: {error}"),
            Self::ProjectAuthority(error) => {
                write!(formatter, "project authority is unavailable: {error}")
            }
            Self::StandardManifestDiscovery(error) => {
                write!(formatter, "standard manifest discovery failed: {error}")
            }
            Self::StandardManifestIndex(error) => {
                write!(formatter, "invalid standard manifest rule index: {error}")
            }
            Self::Standard(error) => write!(formatter, "invalid standard bundle: {error}"),
            Self::ContractState(error) => write!(formatter, "invalid contract state: {error}"),
            Self::ObservationPolicy(error) => {
                write!(formatter, "invalid observation policy: {error}")
            }
            Self::Snapshot(error) => write!(formatter, "snapshot construction failed: {error}"),
            Self::InputMismatch(path) => write!(
                formatter,
                "loaded input `{path}` does not match the stabilized snapshot"
            ),
            Self::RustAnalyzer(error) => write!(formatter, "Rust test analysis failed: {error}"),
            Self::ImplementationObservation(error) => {
                write!(formatter, "implementation observation failed: {error}")
            }
            Self::ProgramSemantics(error) => {
                write!(formatter, "program semantics failed: {error}")
            }
            Self::FunctionContracts(error) => {
                write!(formatter, "function contracts failed: {error}")
            }
            Self::SemanticAnalysis(error) => {
                write!(formatter, "semantic analysis failed: {error}")
            }
            Self::StateContracts(error) => {
                write!(formatter, "state contracts failed: {error}")
            }
            Self::StateEffectAnalysis(error) => {
                write!(formatter, "state and effect analysis failed: {error}")
            }
            Self::SemanticConformance(error) => {
                write!(formatter, "semantic conformance failed: {error}")
            }
            Self::InformationFlowPolicy(error) => {
                write!(formatter, "information-flow policy failed: {error}")
            }
            Self::InformationFlowAnalysis(error) => {
                write!(formatter, "information-flow analysis failed: {error}")
            }
            Self::EnvironmentContracts(error) => {
                write!(formatter, "environment contracts failed: {error}")
            }
            Self::EnvironmentalAnalysis(error) => {
                write!(formatter, "environmental analysis failed: {error}")
            }
            Self::BehaviorRealizationContracts(error) => {
                write!(formatter, "behavior realization contracts failed: {error}")
            }
            Self::BehavioralRealization(error) => {
                write!(formatter, "behavioral realization failed: {error}")
            }
            Self::ArchitectureDiagnostics(error) => {
                write!(
                    formatter,
                    "architecture diagnostic derivation failed: {error}"
                )
            }
            Self::BehavioralSemantics(error) => {
                write!(formatter, "behavioral semantics failed: {error}")
            }
            Self::Documentation(error) => {
                write!(formatter, "documentation evaluation failed: {error}")
            }
            Self::ReferenceResolution(error) => {
                write!(formatter, "reference resolution failed: {error}")
            }
            Self::SourceArchitecture(error) => {
                write!(formatter, "source architecture failed: {error}")
            }
            Self::Evaluation(error) => {
                write!(formatter, "snapshot rule evaluation failed: {error}")
            }
            Self::FindingGovernance(error) => {
                write!(formatter, "finding governance failed: {error}")
            }
            Self::Certification(error) => {
                write!(formatter, "snapshot certification failed: {error}")
            }
            Self::AffectedAnalysis(error) => {
                write!(formatter, "affected analysis failed: {error}")
            }
        }
    }
}

fn fmt_source_limit(error: &AuditError, formatter: &mut Formatter<'_>) -> fmt::Result {
    let AuditError::ResidentSourceLimit {
        source_bytes,
        file_count,
        max_source_bytes,
        max_files,
    } = error
    else {
        return Err(fmt::Error);
    };
    write!(
        formatter,
        "resident source RESOURCE_LIMIT: {source_bytes} bytes/{file_count} files exceeds {max_source_bytes} bytes/{max_files} files"
    )
}

impl Error for AuditError {}

impl From<CertificationError> for AuditError {
    fn from(value: CertificationError) -> Self {
        Self::Certification(value)
    }
}

fn query_toolchain_inputs(files: &SourceView) -> serde_json::Value {
    let mut declarations = Vec::new();
    for path in [
        "rust-toolchain.toml",
        "_data/rust_toolchain.toml",
        "rust-toolchain",
    ] {
        let Some(bytes) = files.bytes(path) else {
            continue;
        };
        let parsed = std::str::from_utf8(bytes)
            .map_err(|error| error.to_string())
            .and_then(|text| {
                if path == "rust-toolchain" {
                    Ok(serde_json::json!({"channel":text.trim()}))
                } else {
                    toml::from_str::<toml::Value>(text)
                        .map(|value| serde_json::json!({"channel": value.get("toolchain").and_then(|toolchain|toolchain.get("channel")).and_then(toml::Value::as_str)}))
                        .map_err(|error| error.to_string())
                }
            });
        declarations.push(match parsed {
            Ok(value) => {
                serde_json::json!({"path":path,"state":"PARSED_DECLARATION","declared":value})
            }
            Err(error) => {
                serde_json::json!({"path":path,"state":"INVALID_DECLARATION","reason":error})
            }
        });
    }
    serde_json::json!({"declared_inputs":declarations,"execution":"NOT_PERFORMED"})
}

/// Explicit bounded endpoint evaluation for state comparison. No project code executes.
pub(crate) fn compile_comparison_view(root: &Path) -> Result<StateView, AuditError> {
    compile_repository_state_view_selected(root, None, Some((32 * 1024 * 1024, 50_000)))
}
/// Capture a bounded, source-bound comparison endpoint with pinned workspace observations.
/// Test discovery is optional and never admits a native suite outcome.
///
/// # Errors
/// Rejects mismatched source, unsupported observations and invalid comparison assets.
pub fn capture_workspace_comparison(
    root: &Path,
    workspace: GoCertificationWorkspace<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
    version: u16,
    tests: Option<(
        &RepositoryGoCcgPreparation,
        &str,
        &[GoSelectedTestInventory],
    )>,
) -> Result<crate::state_governance::ComparisonState, AuditError> {
    let limits = (32 * 1024 * 1024, 50_000);
    let (files, _) = observe_resident_source_bounded(root, limits.0, limits.1)?;
    let source = certification_source_digest(&files);
    drop(files);
    let capture = |stack: &CertificationSemanticStack, _: EvaluationPhaseRecorder| {
        if certification_source_digest(&stack.observed_files) != source {
            return Err(AuditError::InputMismatch(
                "comparison source changed during capture".into(),
            ));
        }
        let view = finish_state_view(
            root,
            empty_state_view(source, None),
            stack,
            None,
            Some(limits),
        )?;
        evaluated_comparison(stack, &stack.ownerships, view)
    };
    if let Some((prepared, toolchain, inventories)) = tests {
        with_selected_test_stack(
            prepared.analysis(root)?,
            root,
            prepared,
            toolchain,
            inventories,
            workspace,
            launch,
            version,
            &[],
            capture,
        )
    } else {
        with_go_projection_stack(
            root,
            workspace.selected,
            workspace.build_context,
            workspace.collector,
            launch,
            version,
            capture,
        )
    }
}

fn lifecycle_comparison(
    stack: &CertificationSemanticStack,
    ownerships: &[SourceOwnership],
) -> Result<crate::state_governance::ComparisonState, AuditError> {
    let application = application_from_stack(stack, &BTreeMap::new())?;
    let status = match application.assessment.decision {
        crate::assessment::AssessmentDecision::Satisfied => StateViewStatus::Complete,
        crate::assessment::AssessmentDecision::NotSatisfied => StateViewStatus::Negative,
        crate::assessment::AssessmentDecision::NotEvaluable => StateViewStatus::Partial,
        crate::assessment::AssessmentDecision::Invalid => StateViewStatus::Invalid,
    };
    let view = StateView {
        schema: "urn:fortress:derived:v3:state-view".into(),
        schema_version: 3,
        source_ref: application.declaration.binding.subject_ref.clone(),
        status,
        detail: None,
        application: Some(application),
        portable_evidence_graph: None,
    };
    evaluated_comparison(stack, ownerships, view)
}

fn evaluated_comparison(
    stack: &CertificationSemanticStack,
    ownerships: &[SourceOwnership],
    view: StateView,
) -> Result<crate::state_governance::ComparisonState, AuditError> {
    let mut assets = crate::transition_load::assets_from_evaluated_source(
        &stack.observed_files,
        &view,
        Some(&stack.ccg),
        Some(&stack.standard),
        ownerships,
        Some((&stack.observed_files, stack.reference_resolution.index())),
    )
    .map_err(|e| AuditError::InputMismatch(e.to_string().into()))?;
    if stack
        .models
        .psm
        .native_graphs()
        .is_some_and(|graphs| graphs.iter().any(|graph| graph.language == "go"))
    {
        let authorities = ownerships
            .iter()
            .map(SourceOwnership::source_path)
            .filter(|path| path.strip_suffix(".go").is_some())
            .flat_map(|path| go_source_manifest_dependencies(path, &stack.observed_files))
            .collect::<BTreeSet<_>>();
        for input in &mut assets.inputs {
            if authorities.contains(&format!("authority:{}", input.path)) {
                input.roles.insert(
                    crate::state_governance::Axis::Authority,
                    input.content_ref.clone(),
                );
            }
        }
    }
    let state=crate::state_governance::ComparisonState{schema:"urn:fortress:derived:v2:comparison-state".into(),schema_version:2,source_ref:Some(view.source_ref.clone()),view:Some(view),retained_application:None,assets:Some(assets),origin_ref:None,limitations:vec!["Read-only lifecycle capture reuses existing compiled owner results; no project execution or producer authentication is inferred.".into()]};
    state
        .validate()
        .map_err(|e| AuditError::InputMismatch(e.to_string().into()))?;
    Ok(state)
}
fn refresh_lifecycle_governance(
    stack: &mut CertificationSemanticStack,
    authority: &FindingGovernanceDocument,
) -> Result<(), AuditError> {
    let state = lifecycle_comparison(
        stack,
        if stack.models.psm.native_graphs().is_some() {
            &stack.ownerships
        } else {
            &[]
        },
    )?;
    let context = crate::lifecycle_load::current_context(&state, authority, None)
        .map_err(|e| AuditError::InputMismatch(e.to_string().into()))?;
    let governance = crate::finding_governance::evaluate_finding_governance_in_context(
        stack.evaluation.findings(),
        Some(authority),
        stack.standard.id(),
        stack.standard.edition(),
        &context,
    )
    .map_err(AuditError::FindingGovernance)?;
    stack.audit.finding_governance = governance.clone();
    stack.finding_governance = governance;
    Ok(())
}
/// Explicit bounded current capture for reviewed lifecycle proposals, using one owner evaluation.
/// # Errors
/// Refuses invalid authority, unstable source or resource exhaustion; runs no project code.
pub fn capture_finding_inputs(
    root: &Path,
) -> Result<
    (
        crate::state_governance::ComparisonState,
        Vec<CanonicalFinding>,
    ),
    AuditError,
> {
    let captured = capture_finding_adoption(root)?;
    Ok((captured.state, captured.findings))
}
/// One stabilized admission capture and its actual registered Standard metadata.
pub struct FindingCapture {
    /// Exact immutable comparison input.
    pub state: crate::state_governance::ComparisonState,
    /// Original owner-produced findings.
    pub findings: Vec<CanonicalFinding>,
    /// Actual selected Standard identity.
    pub standard_id: String,
    /// Actual selected Standard edition; never a CLI fallback.
    pub standard_edition: String,
}
/// Captures adoption inputs and selected Standard metadata in one bounded evaluation.
/// # Errors
/// Refuses unstable source, invalid authority and resource admission failures.
pub fn capture_finding_adoption(root: &Path) -> Result<FindingCapture, AuditError> {
    let (project, observation, files) =
        capture_resident_source(root, Some((32 * 1024 * 1024, 50_000)))?;
    let analysis = prepare_analysis_from_observed(project, observation, files, Some(&[]))?;
    if analysis.project_state != ProjectGovernanceState::Declared
        || analysis.ccg().is_none()
        || !analysis.ownership_diagnostics.is_empty()
    {
        return Err(AuditError::ContractState(
            "lifecycle capture requires valid declared authority".into(),
        ));
    }
    let prepared = prepare_audit_from_analysis(root, analysis)?;
    let mut measurements = EvaluationPhaseRecorder::new();
    let stack = compile_transient_certification_stack(prepared, &mut measurements)?;
    let state = lifecycle_comparison(&stack, &stack.ownerships)?;
    let (_, _, after) = capture_resident_source(root, Some((32 * 1024 * 1024, 50_000)))?;
    if after != stack.observed_files {
        return Err(AuditError::InputMismatch(
            "source changed during lifecycle capture".into(),
        ));
    }
    Ok(FindingCapture {
        state,
        findings: stack.evaluation.findings().to_vec(),
        standard_id: stack.standard.id().into(),
        standard_edition: stack.standard.edition().into(),
    })
}
/// Captures a selected complete Go v8 workspace for shared finding lifecycle review.
///
/// # Errors
/// Refuses unverified host evidence, source drift, invalid governance, and resource limits.
pub fn capture_finding_adoption_with_go_workspace_v8(
    root: &Path,
    selected: GoWorkspaceSelection<'_>,
    build_context: GoBuildContext,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
) -> Result<FindingCapture, AuditError> {
    capture_finding_adoption_with_go_workspace_version(
        root,
        selected,
        build_context,
        collector,
        launch,
        8,
    )
}

/// Applies the selected complete workspace protocol to the same governed source.
///
/// # Errors
/// Refuses incomplete coverage, invalid evidence or source drift.
pub fn capture_finding_adoption_with_go_workspace_version(
    root: &Path,
    selected: GoWorkspaceSelection<'_>,
    build_context: GoBuildContext,
    collector: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
    version: u16,
) -> Result<FindingCapture, AuditError> {
    if !matches!(version, 8 | 9) {
        return Err(AuditError::InputMismatch(
            "complete Go workspace protocol required".into(),
        ));
    }
    let (evidence, prepared, native) = prepare_selected_go_workspace_audit(
        root,
        selected,
        build_context,
        collector,
        launch,
        version,
    )?;
    let mut measurements = EvaluationPhaseRecorder::new();
    let stack = compile_transient_certification_stack_selected(
        prepared,
        &mut measurements,
        evidence.observed.as_ref(),
        Some(GoProgramSelection {
            receipt: &evidence.receipt,
            ownerships: &evidence.native_ownerships,
            tests: &[],
        }),
        &native,
    )?;
    let state = lifecycle_comparison(&stack, &stack.ownerships)?;
    evidence
        .source
        .revalidate()
        .map_err(native_program_capture_error)?;
    Ok(FindingCapture {
        state,
        findings: stack.evaluation.findings().to_vec(),
        standard_id: stack.standard.id().into(),
        standard_edition: stack.standard.edition().into(),
    })
}

/// Captures exact comparison assets from the same source bound by a supplied endpoint.
pub(crate) fn prepare_comparison_assets(
    root: &Path,
    view: &StateView,
) -> Result<crate::state_governance::StateAssets, AuditError> {
    let (files, _) = observe_resident_source_bounded(root, 32 * 1024 * 1024, 50_000)?;
    if certification_source_digest(&files) != view.source_ref {
        return Err(AuditError::InputMismatch(
            "comparison source changed during capture".into(),
        ));
    }
    let prepared = prepare_analysis_from_view(files.clone()).ok();
    crate::transition_load::assets_from_source(
        &files,
        view,
        prepared.as_ref().and_then(PreparedAnalysis::ccg),
        prepared.as_ref().map(|p| &p.standard.bundle),
        prepared
            .as_ref()
            .map_or(&[][..], |p| p.ownerships.as_slice()),
    )
    .map_err(|e| AuditError::InputMismatch(e.to_string().into()))
}

fn application_authority_preimage(
    stack: &CertificationSemanticStack,
) -> Result<serde_json::Value, AuditError> {
    let mut scoped_profiles = stack
        .profiles
        .references()
        .iter()
        .map(|p| (None, p))
        .collect::<Vec<_>>();
    for (module, selection) in stack.profiles.module_overrides() {
        scoped_profiles.extend(selection.references().iter().map(|p| (Some(module), p)));
    }
    Ok(serde_json::json!([
        "application-authority-v1",
        crate::control_layout::ControlLayout::standard().digest(),
        crate::profile::ApplicationAssessmentPolicy::installed()
            .map_err(|e| AuditError::ContractState(e.to_string().into()))?
            .digest(),
        stack.standard.digest(),
        scoped_profiles,
        stack
            .observed_files
            .get(crate::control_layout::PROJECT_CONFIGURATION_PATH)
            .map(|b| format!("sha256:{:x}", Sha256::digest(b))),
        &stack.finding_governance_authority_digest,
    ]))
}

fn flow_application_rules(
    stack: &CertificationSemanticStack,
) -> Result<Vec<crate::application::ApplicationRuleInput>, AuditError> {
    let model = stack.models.information_flow.model();
    if !model.operation_profile_selected() {
        return Ok(Vec::new());
    }
    let claims = model
        .operation_claim_projections()
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| AuditError::ContractState(e.to_string().into()))?;
    let result = claims
        .iter()
        .filter(|claim| claim["verdict"] != "NOT_APPLICABLE")
        .map(|claim| crate::application::ApplicationRuleInput {
            rule_id: claim["id"].as_str().unwrap_or_default().into(),
            outcome: match claim["verdict"].as_str() {
                Some("SUPPORTED_VIOLATION") => crate::application::ApplicationRuleOutcome::Failed,
                Some("NO_SUPPORTED_VIOLATION") => {
                    crate::application::ApplicationRuleOutcome::Passed
                }
                Some("NOT_APPLICABLE") => crate::application::ApplicationRuleOutcome::NotApplicable,
                _ => crate::application::ApplicationRuleOutcome::Unsupported,
            },
            applicable: claim["verdict"] != "NOT_APPLICABLE",
            findings: claim["findings"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(serde_json::Value::as_str)
                .map(str::to_owned)
                .collect(),
            detail: claim.to_string(),
            applicability_reason: Some("EXACT_CONTEXT_EXPLICIT_DATA_FLOW_ONLY".into()),
        })
        .collect::<Vec<_>>();

    Ok(result)
}

fn selected_flow_scope(profiles: &ResolvedProfiles) -> crate::information_flow::FlowSelection {
    crate::information_flow::FlowSelection {
        project: profiles
            .references()
            .iter()
            .any(|reference| reference.id == crate::information_flow::FLOW_PROFILE_ID),
        modules: profiles
            .module_overrides()
            .iter()
            .filter(|(_, selection)| {
                selection
                    .references()
                    .iter()
                    .any(|p| p.id == crate::information_flow::FLOW_PROFILE_ID)
            })
            .map(|(id, _)| id.clone())
            .collect(),
    }
}

fn selected_behavior_scope(
    profiles: &ResolvedProfiles,
) -> crate::behavioral_realization::BehaviorSelection {
    crate::behavioral_realization::BehaviorSelection {
        project: profiles
            .references()
            .iter()
            .any(|p| p.id == crate::behavioral_realization::BEHAVIOR_PROFILE_ID),
        modules: profiles
            .module_overrides()
            .iter()
            .filter(|(_, s)| {
                s.references()
                    .iter()
                    .any(|p| p.id == crate::behavioral_realization::BEHAVIOR_PROFILE_ID)
            })
            .map(|(id, _)| id.clone())
            .collect(),
    }
}
fn behavior_application_rules(
    stack: &CertificationSemanticStack,
) -> Vec<crate::application::ApplicationRuleInput> {
    stack
        .realized
        .graph()
        .bounded_analysis()
        .into_iter()
        .flat_map(crate::behavioral_realization::BoundedBehaviorEvaluation::claims)
        .filter(|c| c["verdict"] != "NOT_APPLICABLE")
        .map(|c| crate::application::ApplicationRuleInput {
            rule_id: c["id"].as_str().unwrap_or_default().into(),
            outcome: match c["verdict"].as_str() {
                Some("SUPPORTED_VIOLATION") => crate::application::ApplicationRuleOutcome::Failed,
                Some("NO_SUPPORTED_VIOLATION") => {
                    crate::application::ApplicationRuleOutcome::Passed
                }
                _ => crate::application::ApplicationRuleOutcome::Unsupported,
            },
            applicable: true,
            findings: c["findings"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(serde_json::Value::as_str)
                .map(str::to_owned)
                .collect(),
            detail: c.to_string(),
            applicability_reason: Some("EXACT_CONTEXT_BOUNDED_STATIC_CHECKPOINTS".into()),
        })
        .collect()
}

/// Complete immutable migration evaluation through the existing canonical owners.
/// No source or authority is accepted by this adapter merely because it is proposed.
pub(crate) fn evaluate_migration_source(
    source: &SourceView,
) -> Result<crate::migration_governance::MigrationEvaluation, AuditError> {
    evaluate_candidate_source(source, None).map(|(evaluation, _)| evaluation)
}

/// Existing-owner findings retained beside a candidate endpoint; no second evaluation.
#[derive(Clone)]
pub(crate) struct CandidateOwnerFacts {
    pub(crate) affected_snapshot: AffectedSnapshot,
    pub(crate) governance: FindingGovernanceEvaluation,
    pub(crate) findings: Vec<CanonicalFinding>,
    pub(crate) standard: (String, String),
}
pub(crate) type CandidateEndpoint = (
    crate::migration_governance::MigrationEvaluation,
    Option<CandidateOwnerFacts>,
);

/// Selects the existing resident capability using preparation facts only.
/// A joined worker preserves parser-epoch ownership; unsupported or invalid
/// declarations retain the original canonical cold/error path.
pub(crate) fn candidate_supports_session(source: &SourceView) -> Result<bool, AuditError> {
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .name("fortress-candidate-admission".into())
            .spawn_scoped(scope, || {
                prepare_analysis_from_view(source.clone()).is_ok_and(|analysis| {
                    analysis.project_state == ProjectGovernanceState::Declared
                        && analysis.ccg().is_some()
                        && analysis.ownership_diagnostics.is_empty()
                })
            })
            .map_err(|e| {
                AuditError::InputMismatch(
                    format!("Candidate admission worker unavailable: {e}").into(),
                )
            })?
            .join()
            .map_err(|_| AuditError::InputMismatch("Candidate admission worker failed".into()))
    })
}

/// Composes existing resident results only when their entire observed source is exact.
pub(crate) fn evaluate_candidate_source(
    source: &SourceView,
    resident: Option<&ResidentEvaluation>,
) -> Result<CandidateEndpoint, AuditError> {
    evaluate_selected_candidate(source, resident, None)
}

pub(crate) fn evaluate_selected_candidate(
    source: &SourceView,
    resident: Option<&ResidentEvaluation>,
    go: Option<(&crate::go_observation::GoOverlayHost, bool)>,
) -> Result<CandidateEndpoint, AuditError> {
    // Canonical parsing also observes test syntax. A joined per-request worker
    // bounds its thread-local token/span storage across repeated cold requests
    // and resident projection assembly; finished owner facts are Send + Sync.
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .name("fortress-candidate-canonical".into())
            .spawn_scoped(scope, || {
                evaluate_candidate_source_inner(source, resident, go)
            })
            .map_err(|e| {
                AuditError::InputMismatch(
                    format!("Canonical candidate worker unavailable: {e}").into(),
                )
            })?
            .join()
            .map_err(|_| {
                AuditError::InputMismatch(
                    "Canonical candidate worker failed; no result retained.".into(),
                )
            })?
    })
}

fn candidate_inputs(
    source: &SourceView,
    resident: Option<&ResidentEvaluation>,
    go: Option<(&crate::go_observation::GoOverlayHost, bool)>,
) -> Result<(PreparedAnalysis, CandidateTests), AuditError> {
    let (analysis, tests) = if let Some(r) = resident {
        (
            prepare_view_with_tests(source.clone(), Some(&r.go_test_facts))?,
            CandidateTests::default(),
        )
    } else {
        prepare_candidate_analysis(source.clone(), go)?
    };
    if go.is_some()
        && (resident.is_some()
            || analysis.project_state != ProjectGovernanceState::Declared
            || &analysis.observed_files != source)
    {
        return Err(AuditError::InputMismatch(
            "Go overlays require an exact declared source view without exclusions".into(),
        ));
    }
    Ok((analysis, tests))
}

fn evaluate_candidate_source_inner(
    source: &SourceView,
    resident: Option<&ResidentEvaluation>,
    go: Option<(&crate::go_observation::GoOverlayHost, bool)>,
) -> Result<CandidateEndpoint, AuditError> {
    use crate::migration_governance::{
        MigrationEvaluation, MigrationValidation as V, MigrationValidationFact as Fact,
        MigrationValidationState as S,
    };
    let (analysis, tests) = candidate_inputs(source, resident, go)?;
    let evaluated_source = analysis.observed_files.clone();
    let ownership = migration_ownership(&analysis, source)?;
    let mut validations = BTreeMap::from([(
        V::EvaluationCompleted,
        Fact {
            state: S::Satisfied,
            evidence_refs: vec![],
            detail: "Complete canonical immutable evaluation; no project code executed.".into(),
        },
    )]);
    let (state, owner_facts) = if analysis.project_state == ProjectGovernanceState::Absent {
        let subject = certification_source_digest(&evaluated_source);
        let view = StateView {
            schema: "urn:fortress:derived:v3:state-view".into(),
            schema_version: 3,
            source_ref: subject.clone(),
            status: StateViewStatus::Ungoverned,
            detail: analysis.project_detail.clone(),
            application: None,
            portable_evidence_graph: None,
        };
        let assets = crate::transition_load::assets_from_source(
            &evaluated_source,
            &view,
            analysis.ccg(),
            Some(&analysis.standard.bundle),
            &analysis.ownerships,
        )
        .map_err(|e| AuditError::InputMismatch(e.to_string().into()))?;
        validations.insert(
            V::GovernanceDeclared,
            Fact {
                state: S::NotApplicable,
                evidence_refs: vec![],
                detail: "No declared governance; absence is not conformance.".into(),
            },
        );
        (crate::state_governance::ComparisonState {schema:"urn:fortress:derived:v2:comparison-state".into(),schema_version:2,source_ref:Some(subject),view:Some(view),retained_application:None,assets:Some(assets),origin_ref:None,limitations:vec!["Canonical ungoverned source evaluation; no execution, authentication or semantic pass inferred.".into()]}, None)
    } else if let Some(r) = resident {
        let (observed, state, audit, affected_snapshot) = (
            &r.source_view,
            &r.comparison_state,
            &r.audit,
            &r.affected_snapshot,
        );
        if observed != &evaluated_source
            || state.source_ref.as_deref()
                != Some(certification_source_digest(&evaluated_source).as_str())
        {
            return Err(AuditError::InputMismatch(
                "Resident candidate does not bind complete canonical observed source".into(),
            ));
        }
        migration_validation_facts(state, audit.enforcement_success(), &mut validations);
        (
            state.clone(),
            Some(CandidateOwnerFacts {
                affected_snapshot: affected_snapshot.clone(),
                governance: audit.finding_governance().clone(),
                findings: audit.findings().to_vec(),
                standard: (audit.standard_id().into(), audit.standard_edition().into()),
            }),
        )
    } else {
        evaluate_declared_migration(analysis, &mut validations, go, &tests)?
    };
    state
        .validate()
        .map_err(|e| AuditError::InputMismatch(e.to_string().into()))?;
    let protected_inputs = crate::authority_load::roles_with_ownership(
        &crate::authority_load::AuthoritySnapshot {
            schema: "urn:fortress:derived:v2:authority-snapshot".into(),
            schema_version: 2,
            state: state.clone(),
            files: source.files().clone(),
        },
        &ownership,
    )
    .map_err(|e| AuditError::InputMismatch(e.to_string().into()))?;
    Ok((
        MigrationEvaluation {
            state,
            evaluated_source,
            ownership,
            protected_inputs,
            validations,
        },
        owner_facts,
    ))
}

fn migration_ownership(
    analysis: &PreparedAnalysis,
    source: &SourceView,
) -> Result<BTreeMap<String, String>, AuditError> {
    let mut ownership = analysis
        .ownerships
        .iter()
        .filter(|o| o.authority() == SourceOwnershipAuthority::DeclaredModule)
        .map(|o| (o.source_path().into(), o.owner().into()))
        .collect::<BTreeMap<String, String>>();
    if let Some(ccg) = analysis.ccg() {
        let paths = source.keys().cloned().collect::<Vec<_>>();
        let logical = analysis
            .project_configuration
            .as_ref()
            .map_or(&[][..], ProjectConfiguration::logical_modules);
        let logical_ids = logical
            .iter()
            .map(crate::project::LogicalModuleDeclaration::module)
            .collect::<BTreeSet<_>>();
        let physical = ccg
            .modules()
            .iter()
            .filter(|(id, _)| !logical_ids.contains(id.as_str()))
            .map(|(id, module)| ModuleTerritory::new(id, module.path()))
            .collect::<Vec<_>>();
        let known_ids = ccg.modules().keys().cloned().collect::<BTreeSet<_>>();
        let complete =
            crate::implementation_observation::resolve_inventory_ownership_with_logical_modules(
                paths.iter().map(String::as_str),
                &physical,
                logical,
                &known_ids,
            );
        if !complete.diagnostics().is_empty() {
            return Err(AuditError::InputMismatch(
                "Full physical source has ambiguous declared logical ownership".into(),
            ));
        }
        let logical_paths = complete
            .ownerships()
            .iter()
            .filter(|o| o.basis() == SourceOwnershipBasis::LogicalPathBinding)
            .map(crate::implementation_observation::SourceOwnership::source_path)
            .collect::<BTreeSet<_>>();
        ownership = complete
            .ownerships()
            .iter()
            .filter(|o| o.authority() == SourceOwnershipAuthority::DeclaredModule)
            .map(|o| (o.source_path().into(), o.owner().into()))
            .collect();
        let architecture =
            ArchitectureManifest::from_ccg_with_excluded_territories(ccg, &paths, &logical_ids);
        let resolved = crate::ownership::evaluate_file_ownership(
            &architecture,
            &paths,
            analysis.standard.bundle.edition(),
        )
        .map_err(|e| AuditError::InputMismatch(e.to_string().into()))?;
        if !resolved.findings().is_empty() {
            return Err(AuditError::InputMismatch(
                "Full physical migration input ownership is incomplete or ambiguous.".into(),
            ));
        }
        for assignment in resolved.assignments() {
            // Explicit binding is the existing source owner's authority, while this
            // physical fallback supplies ownership for non-Rust and excluded files.
            if logical_paths.contains(assignment.path()) {
                continue;
            }
            if ownership
                .insert(assignment.path().into(), assignment.owner().into())
                .is_some_and(|old| old != assignment.owner())
            {
                return Err(AuditError::InputMismatch(
                    "conflicting canonical source ownership in migration scope".into(),
                ));
            }
        }
    }
    Ok(ownership)
}

/// Actual bounded physical source scope; candidate exclusions cannot hide migration edits.
pub(crate) fn observe_migration_source(root: &Path) -> Result<SourceView, AuditError> {
    let policy = crate::migration_adapter::physical_policy()
        .map_err(|e| AuditError::InputMismatch(e.to_string().into()))?;
    let observation = observe_repository_stably_bounded(
        root,
        &policy,
        &crate::migration_adapter::physical_limits(),
    )
    .map_err(AuditError::Snapshot)?;
    SourceView::from_bytes(read_observed_files(root, &observation)?)
        .map_err(|e| AuditError::InputMismatch(e.to_string().into()))
}

/// Candidate readers validate the existing registered CONTROL inventory before and after
/// physical observation. MIGRATE retains its separate lease-owned observation during apply.
pub(crate) fn observe_candidate_source(root: &Path) -> Result<SourceView, AuditError> {
    let limits = Some((crate::migration_governance::MAX_MIGRATION_BYTES, 50_000));
    validate_control_namespace(root, limits)?;
    let source = observe_migration_source(root)?;
    validate_control_namespace(root, limits)?;
    Ok(source)
}

/// Reuses complete canonical evaluation for initial-baseline preparation before any write.
pub(crate) fn audit_migration_source(source: &SourceView) -> Result<AuditResult, AuditError> {
    let analysis = prepare_analysis_from_view(source.clone())?;
    let prepared = prepare_audit_from_analysis(Path::new("."), analysis)?;
    let mut measurements = EvaluationPhaseRecorder::new();
    Ok(compile_transient_certification_stack(prepared, &mut measurements)?.audit)
}

#[derive(Default)]
struct CandidateTests {
    toolchain: String,
    inventories: Vec<GoSelectedTestInventory>,
    facts: Vec<CcgObservedTestFact>,
}

fn prepare_candidate_analysis(
    view: SourceView,
    go: Option<(&crate::go_observation::GoOverlayHost, bool)>,
) -> Result<(PreparedAnalysis, CandidateTests), AuditError> {
    let mut tests = CandidateTests::default();
    if let Some((host, _)) = go
        && host.selects_tests()
    {
        require_suite_build(host.context().0)?;
        let (toolchain, inventories) = host
            .select_tests(&view)
            .map_err(|e| AuditError::InputMismatch(e.into()))?
            .ok_or_else(|| AuditError::InputMismatch("Missing Go selection".into()))?;
        let declarations =
            crate::go_test_analyzer::observe_go_test_governance(&inventories, view.files())
                .map_err(|e| AuditError::InputMismatch(e.to_string().into()))?;
        let facts = declarations
            .iter()
            .filter_map(crate::go_test_analyzer::GoTestGovernanceFact::governed_fact)
            .collect::<BTreeSet<_>>();
        if facts.is_empty() || facts.len() != declarations.len() {
            return Err(AuditError::InputMismatch(
                "Incomplete governed Go Test selection".into(),
            ));
        }
        tests = CandidateTests {
            toolchain,
            inventories,
            facts: facts.into_iter().collect(),
        };
    }
    Ok((prepare_view_with_tests(view, Some(&tests.facts))?, tests))
}

fn compile_candidate_stack(
    prepared: PreparedAudit,
    analysis: &PreparedAnalysis,
    preparation: PreparationRequest<'_>,
    measurements: &mut EvaluationPhaseRecorder,
    go: Option<(&crate::go_observation::GoOverlayHost, bool)>,
    tests: &CandidateTests,
) -> Result<PreparedCertificationStack, AuditError> {
    if let Some((host, actual)) = go {
        let binding = bind_prepared_native_source(
            analysis.clone(),
            "Go",
            NativeAuthorityScope::Dependencies,
        )?;
        let facts = host
            .observe(
                &prepared.observed_files,
                &binding,
                actual,
                &tests.inventories,
            )
            .map_err(|e| AuditError::InputMismatch(e.to_string().into()))?;
        if host.selects_tests() {
            require_suite_packages(
                &facts.receipt,
                facts.observed.is_some(),
                &tests.toolchain,
                &tests.inventories,
            )?;
        }
        let context = NativeRegionContext {
            actual,
            view: &prepared.observed_files,
            manifest_ref: &binding.source_manifest_digest,
            authority_ref: &binding.authority_digest,
        };
        let native = workspace_artifacts(&context, &facts.receipt, &tests.inventories)?;
        compile_certification_stack_from_prepared(
            prepared,
            preparation,
            measurements,
            facts.observed.as_ref(),
            Some(GoProgramSelection {
                receipt: &facts.receipt,
                ownerships: &facts.native_ownerships,
                tests: &tests.inventories,
            }),
            &native,
        )
    } else {
        compile_certification_stack_from_prepared(
            prepared,
            preparation,
            measurements,
            None,
            None,
            &NativeArtifactProjection::default(),
        )
    }
}

fn evaluate_declared_migration(
    analysis: PreparedAnalysis,
    validations: &mut BTreeMap<
        crate::migration_governance::MigrationValidation,
        crate::migration_governance::MigrationValidationFact,
    >,
    go: Option<(&crate::go_observation::GoOverlayHost, bool)>,
    tests: &CandidateTests,
) -> Result<
    (
        crate::state_governance::ComparisonState,
        Option<CandidateOwnerFacts>,
    ),
    AuditError,
> {
    if analysis.project_state != ProjectGovernanceState::Declared
        || analysis.ccg().is_none()
        || !analysis.ownership_diagnostics.is_empty()
    {
        return Err(AuditError::ContractState(
            format!("Migration target requires unambiguous canonical authored authority and ownership. {} {} {}",
                analysis.project_detail.as_deref().unwrap_or(""),
                analysis.ccg_compilation.violations().iter().map(ToString::to_string).collect::<Vec<_>>().join("; "),
                analysis.ownership_diagnostics.iter().map(SourceOwnershipDiagnostic::detail).collect::<Vec<_>>().join("; ")
            ).into(),
        ));
    }
    let affected_inputs = analysis.clone();
    let prepared = prepare_audit_from_analysis(Path::new("."), analysis)?;
    let mut measurements = EvaluationPhaseRecorder::new();
    let stack = compile_candidate_stack(
        prepared,
        &affected_inputs,
        PreparationRequest::Transient,
        &mut measurements,
        go,
        tests,
    )?
    .stack;
    let state = lifecycle_comparison(&stack, &stack.ownerships)?;
    let affected_snapshot = build_affected_snapshot(
        &affected_inputs,
        &stack.models.psm,
        &stack.models.state_effect,
        Some(&stack.semantic_conformance),
    )?;
    migration_validation_facts(&state, stack.audit.enforcement_success(), validations);
    Ok((
        state,
        Some(CandidateOwnerFacts {
            affected_snapshot,
            governance: stack.audit.finding_governance().clone(),
            findings: stack.audit.findings().to_vec(),
            standard: (
                stack.audit.standard_id().into(),
                stack.audit.standard_edition().into(),
            ),
        }),
    ))
}

fn migration_validation_facts(
    state: &crate::state_governance::ComparisonState,
    enforcement_success: bool,
    validations: &mut BTreeMap<
        crate::migration_governance::MigrationValidation,
        crate::migration_governance::MigrationValidationFact,
    >,
) {
    use crate::migration_governance::{
        MigrationValidation as V, MigrationValidationFact as Fact, MigrationValidationState as S,
    };
    let reference = state.source_ref.clone().into_iter().collect::<Vec<_>>();
    validations.insert(
        V::GovernanceDeclared,
        Fact {
            state: S::Satisfied,
            evidence_refs: reference.clone(),
            detail: "Canonical authored authority, CCG and ownership validated.".into(),
        },
    );
    validations.insert(
        V::ProgressiveEnforcement,
        Fact {
            state: if enforcement_success {
                S::Satisfied
            } else {
                S::Failed
            },
            evidence_refs: reference.clone(),
            detail: "Existing finding-governance enforcement, independent of raw findings.".into(),
        },
    );
    let assurance = match state
        .view
        .as_ref()
        .and_then(|v| v.application.as_ref())
        .map(|a| a.assessment.decision)
    {
        Some(crate::assessment::AssessmentDecision::Satisfied) => S::Satisfied,
        Some(
            crate::assessment::AssessmentDecision::NotSatisfied
            | crate::assessment::AssessmentDecision::Invalid,
        ) => S::Failed,
        Some(crate::assessment::AssessmentDecision::NotEvaluable) | None => S::NotEvaluable,
    };
    validations.insert(V::ProfileAssurance, Fact { state: assurance, evidence_refs: reference, detail: "Existing Profile Assessment; supported contradiction, invalid input and unavailable support remain distinct in the retained assessment. Migration does not execute tests or invent verification evidence.".into() });
}
