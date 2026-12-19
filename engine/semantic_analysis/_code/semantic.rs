//! Function Contract and interprocedural semantic-domain analysis.
//!
//! This Module consumes PSM facts and authored Function Contract v3-v5 sources.
//! It does not parse Rust, modify the CCG, or map functions to BFG checkpoints.

pub(crate) const PROGRAM_DOMAIN_RULE_SOURCE: &str =
    include_str!("../_data/program_domain_rule.json");

#[path = "domain.rs"]
mod domain;
#[path = "function_contract.rs"]
mod function_contract;
#[path = "native_calls.rs"]
mod native_calls;
#[path = "native_return_contract.rs"]
mod native_return_contract;
#[path = "native_sensitivity.rs"]
mod native_sensitivity;

use crate::program_semantics::native_graph::{NativePointerObservations, PointerOrigin};
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::{self, Display, Formatter};
use std::sync::Arc;

pub use domain::{IntegerInterval, SemanticDomain};
pub(crate) use function_contract::resolve_domain_for_semantic;
pub use function_contract::{
    DomainSpecification, FUNCTION_CONTRACT_SCHEMA, FUNCTION_CONTRACT_SCHEMA_VERSION,
    FunctionContract, FunctionContractError, FunctionContractSource, FunctionEffect,
    FunctionEffectPolicy, FunctionInformationFlow, FunctionStateObligation, InformationFlowEnsure,
    InformationFlowRequirement, InformationFlowSource, InformationFlowTarget,
    InformationFlowTransform, InformationFlowTransformKind, ResolvedFunctionContracts,
    canonicalize_function_contract_json, load_function_contracts, resolve_domain,
};
pub use native_return_contract::{
    NATIVE_RETURN_CONTRACT_SCHEMA, NativeReturnContractError, NativeReturnContracts,
};
pub use native_sensitivity::{
    NativeBooleanParameterDisposition, NativeBooleanParameterSensitivity, NativeBooleanSensitivity,
    NativeBooleanSensitivityReason, inspect_native_boolean_sensitivity,
};

pub(crate) use native_calls::{NativeBooleanCallEvaluation, analyze_native_boolean_calls};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::finding::{
    CanonicalFinding, EvaluatorProvenance, FindingCategory, FindingError, FindingLocation,
    FindingOccurrence, RuleFindingDefinition, SourceSpan,
};
use crate::program_semantics::native_body::{NativeScalar, NativeScalarBody};
use crate::program_semantics::native_callable::{
    ComposedProgramSemanticModel, LinkedNativeCallable,
};
use crate::program_semantics::{
    CallResolutionState, ExecutableSymbol, ProgramBody, ProgramCall, ProgramExpression,
    ProgramPattern, ProgramProvenance, ProgramSemanticModel, ProgramStatement, ProgramType,
    SemanticType, ValueTransferKind,
};

/// Draft rule governing supported function-domain consistency.
pub const PROGRAM_DOMAIN_RULE_ID: &str = "PROGRAM-DOMAIN-001";
/// Canonical Semantic Analysis artifact schema identity.
pub const SEMANTIC_ANALYSIS_SCHEMA: &str = "urn:fortress:schema:v2:semantic-analysis";
/// Canonical Semantic Analysis artifact schema version.
pub const SEMANTIC_ANALYSIS_SCHEMA_VERSION: u16 = 2;
/// Semantic version of the abstract interpreter.
pub const SEMANTIC_ANALYSIS_VERSION: &str = "2.0.2";
/// Stable evaluator identity used by normalized findings.
pub const SEMANTIC_ANALYZER_ID: &str = "fortress-semantic-domain-analysis";

const WIDEN_AFTER_ITERATION: usize = 8;

const UNSUPPORTED_SEMANTICS: &[&str] = &[
    "arbitrary_dynamic_dispatch",
    "arbitrary_pointer_provenance",
    "authentication_authorization_state",
    "behavioral_realization",
    "concurrency_interleaving_analysis",
    "cross_thread_flow",
    "database_state",
    "external_api_nondeterminism",
    "floating_point_theorem_proving",
    "general_effect_inference",
    "general_panic_freedom",
    "general_string_language_refinement",
    "heap_object_field_alias_analysis",
    "macro_generated_semantic_expansion",
    "natural_language_requirement_inference",
    "regex_domain_proof",
    "resource_typestate",
    "security_information_flow_proof",
    "smt_general_symbolic_execution",
    "taint_trust_flow",
    "units_currency_semantics",
];

fn fixed_point_iteration_limit() -> usize {
    32
}

/// Per-property epistemic state; absence of proof is never represented as safe.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AnalysisCoverageState {
    /// The supported semantics establish the property.
    Proven,
    /// Some relevant semantics were established and some remained uncertain.
    Partial,
    /// The model retained the full unknown domain.
    Unknown,
    /// Required semantics are outside this analyzer version.
    Unsupported,
}

/// Kind of one semantic compatibility conclusion.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DomainCheckKind {
    /// Caller argument against callee precondition.
    CallPrecondition,
    /// Inferred return against authored postcondition.
    FunctionPostcondition,
    /// Built-in partial operation precondition.
    PartialOperation,
    /// Reachability of an impossible-state assertion.
    ImpossibleStateAssertion,
}

/// Result of one supported domain proof attempt.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct DomainCheck {
    id: String,
    kind: DomainCheckKind,
    producer_symbol: String,
    consumer_symbol: String,
    possible_domain: SemanticDomain,
    required_domain: SemanticDomain,
    state: AnalysisCoverageState,
    provenance: SemanticProvenance,
}

/// One exact source position supporting semantic analysis.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct SemanticProvenance {
    path: String,
    line: u32,
    column: u32,
    symbol: String,
    derivation: String,
    inputs: Vec<String>,
}

impl SemanticProvenance {
    fn from_program(
        provenance: &ProgramProvenance,
        symbol: impl Into<String>,
        derivation: impl Into<String>,
        mut inputs: Vec<String>,
    ) -> Self {
        inputs.sort();
        inputs.dedup();
        Self {
            path: provenance.path().into(),
            line: provenance.location().line(),
            column: provenance.location().column(),
            symbol: symbol.into(),
            derivation: derivation.into(),
            inputs,
        }
    }
}

/// Supported semantic contradiction with an abstract counter-domain.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct SemanticViolation {
    fingerprint: String,
    kind: DomainCheckKind,
    producer_symbol: String,
    consumer_symbol: String,
    producer_domain: SemanticDomain,
    required_domain: SemanticDomain,
    counter_domain: Option<SemanticDomain>,
    flow: Vec<String>,
    message: String,
    provenance: SemanticProvenance,
}

impl SemanticViolation {
    /// Returns deterministic violation identity.
    #[must_use]
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// Returns the supported contradiction category.
    #[must_use]
    pub const fn kind(&self) -> DomainCheckKind {
        self.kind
    }

    /// Returns the exact abstract counter-domain when representable.
    #[must_use]
    pub const fn counter_domain(&self) -> Option<&SemanticDomain> {
        self.counter_domain.as_ref()
    }

    /// Returns the deterministic human-readable conclusion.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

/// Property-specific coverage for one function summary.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct FunctionCoverage {
    precondition_compatibility: AnalysisCoverageState,
    postcondition: AnalysisCoverageState,
    partial_operations: AnalysisCoverageState,
    heap_alias_effects: AnalysisCoverageState,
    concurrency: AnalysisCoverageState,
}

/// One deterministic function semantic summary.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct FunctionSemanticSummary {
    symbol: String,
    input_domains: BTreeMap<String, SemanticDomain>,
    authored_preconditions: Vec<String>,
    inferred_output_domain: SemanticDomain,
    authored_postcondition: Option<SemanticDomain>,
    postcondition_proven: bool,
    exceptional_outcomes: Vec<String>,
    callees: Vec<String>,
    unsupported_semantics: Vec<String>,
    coverage: FunctionCoverage,
    provenance: Vec<SemanticProvenance>,
}

impl FunctionSemanticSummary {
    /// Returns the PSM executable identity.
    #[must_use]
    pub fn symbol(&self) -> &str {
        &self.symbol
    }

    /// Returns the inferred possible result domain.
    #[must_use]
    pub const fn inferred_output_domain(&self) -> &SemanticDomain {
        &self.inferred_output_domain
    }

    /// Returns property-specific proof coverage.
    #[must_use]
    pub const fn coverage(&self) -> &FunctionCoverage {
        &self.coverage
    }
}

/// Aggregate self-analysis counts.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct SemanticAnalysisCoverage {
    functions_analyzed: usize,
    function_contracts: usize,
    function_summaries: usize,
    interprocedural_transfers: usize,
    fixed_point_iterations: usize,
    recursive_components: usize,
    precondition_checks: usize,
    postcondition_proofs: usize,
    partial_operation_checks: usize,
    proven_properties: usize,
    partial_properties: usize,
    unknown_properties: usize,
    unsupported_properties: usize,
    violations: usize,
}

impl SemanticAnalysisCoverage {
    /// Returns analyzed function count.
    #[must_use]
    pub const fn functions_analyzed(self) -> usize {
        self.functions_analyzed
    }

    /// Returns authored Function Contract count.
    #[must_use]
    pub const fn function_contracts(self) -> usize {
        self.function_contracts
    }

    /// Returns supported contradiction count.
    #[must_use]
    pub const fn violations(self) -> usize {
        self.violations
    }
}

/// Canonical Semantic Analysis v1 derived Info document.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SemanticAnalysisModel {
    #[serde(skip)]
    digest_memo: crate::program_semantics::ModelDigestMemo,
    #[serde(rename = "$schema")]
    schema: String,
    schema_version: u16,
    semantic_version: String,
    project_id: Option<String>,
    psm_digest: String,
    function_contract_digest: String,
    summaries: Vec<FunctionSemanticSummary>,
    checks: Vec<DomainCheck>,
    violations: Vec<SemanticViolation>,
    coverage: SemanticAnalysisCoverage,
    unsupported_semantics: Vec<String>,
    provenance: SemanticAnalysisProvenance,
}

impl SemanticAnalysisModel {
    /// Returns the exact PSM identity consumed by this immutable analysis.
    #[must_use]
    pub fn psm_digest(&self) -> &str {
        &self.psm_digest
    }

    pub(crate) fn proves_native_domains(
        &self,
        graph: &crate::program_semantics::native_graph::NativeLanguageGraph,
    ) -> bool {
        let proved = self
            .checks
            .iter()
            .filter(|check| {
                check.state == AnalysisCoverageState::Proven
                    && matches!(
                        (check.kind, check.provenance.derivation.as_str()),
                        (
                            DomainCheckKind::FunctionPostcondition,
                            NATIVE_BOOLEAN_RETURN
                        ) | (DomainCheckKind::PartialOperation, NATIVE_RECEIVER_PRESENT)
                    )
            })
            .map(|check| check.producer_symbol.as_str())
            .collect::<BTreeSet<_>>();
        graph.symbols.iter().all(|symbol| {
            // The test returns no value. Its only reachable operation consumes
            // the predicate's result, whose authored guarantee must be proved.
            let producer = symbol.test_predicate.as_deref().unwrap_or(&symbol.id);
            proved.contains(producer)
        })
    }

    /// Returns function summaries in canonical symbol order.
    #[must_use]
    pub fn summaries(&self) -> &[FunctionSemanticSummary] {
        &self.summaries
    }

    /// Returns supported semantic contradictions.
    #[must_use]
    pub fn violations(&self) -> &[SemanticViolation] {
        &self.violations
    }

    /// Returns aggregate analysis counts.
    #[must_use]
    pub const fn coverage(&self) -> SemanticAnalysisCoverage {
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
    /// Returns an error when the model cannot be serialized.
    pub fn to_canonical_json(&self) -> Result<String, serde_json::Error> {
        let mut json = serde_json::to_string_pretty(self)?;
        json.push('\n');
        Ok(json)
    }

    /// Computes SHA-256 over canonical bytes without embedding the digest.
    ///
    /// # Errors
    ///
    /// Returns an error when canonical serialization fails.
    pub fn digest(&self) -> Result<String, serde_json::Error> {
        self.digest_memo.digest(self)
    }
}

/// Provenance envelope binding analysis to exact authorities.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
struct SemanticAnalysisProvenance {
    psm_authority: String,
    function_contract_authority: String,
    interpretation: String,
}

/// Rule-facing evaluation of one semantic-analysis model.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SemanticAnalysisEvaluation {
    pub(crate) command_coverage: Option<CommandCoverage>,
    model: SemanticAnalysisModel,
    findings: Vec<CanonicalFinding>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct CommandCoverage {
    pub binding: String,
    pub groups: usize,
    pub proved_groups: usize,
    pub proved: usize,
    pub unknown: usize,
    pub unlocated: usize,
    pub generated: usize,
}

impl CommandCoverage {
    pub(crate) fn detail(&self) -> String {
        format!(
            "Command pointer checks established {} direct allocation(s) across {}/{} groups. {} indirect operands remain unknown, {} unlocated operations and {} generated operations are outside source coverage.",
            self.proved,
            self.proved_groups,
            self.groups,
            self.unknown,
            self.unlocated,
            self.generated
        )
    }
}

/// Coordinator-owned reusable domain inputs and exact synchronous trajectories.
///
/// This record is operational state, not a serialized semantic authority.
#[derive(Clone, Default)]
pub struct SemanticAnalysisPreparation {
    binding_digest: String,
    symbols: BTreeSet<String>,
    edges: BTreeSet<(String, String)>,
    units: BTreeMap<String, PreparedDomainUnit>,
    accounted_bytes: usize,
}

impl fmt::Debug for SemanticAnalysisPreparation {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SemanticAnalysisPreparation")
            .field("units", &self.units.len())
            .field("cached_round_cardinality", &self.cached_round_cardinality())
            .field("accounted_bytes", &self.accounted_bytes)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug)]
struct PreparedDomainUnit {
    input_digest: String,
    rounds: Vec<Arc<SemanticDomain>>,
}

/// Operational limits on retained owner inputs and round payloads.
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

impl SemanticAnalysisPreparation {
    /// Returns retained symbol-round values, including each initialized round.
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

/// Actual interpreter and SCC-round work performed by one prepared request.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct SemanticPreparationWork {
    /// Current final diagnostic summaries assembled through the cold producer.
    pub final_summaries_rebuilt: usize,
    /// Symbol-round transfers executed by the existing interpreter.
    pub rebuilt_domain_rounds: usize,
    /// Symbol-round values replayed from identical dependency-closed inputs.
    pub reused_domain_rounds: usize,
    /// Previously unchanged units interpreted beyond their retained trajectory.
    pub extended_domain_rounds: usize,
    /// SCC-rounds containing an executed transfer.
    pub rebuilt_scc_rounds: usize,
    /// SCC-rounds whose complete value set was replayed.
    pub reused_scc_rounds: usize,
    /// A prior preparation could not establish equivalent dependency inputs.
    pub full_reevaluation_required: bool,
    /// Neutral operational explanations, excluded from canonical model bytes.
    pub fallback_reasons: Vec<String>,
}

impl SemanticAnalysisEvaluation {
    /// Returns the canonical derived model.
    #[must_use]
    pub const fn model(&self) -> &SemanticAnalysisModel {
        &self.model
    }

    /// Returns normalized `PROGRAM-DOMAIN-001` findings.
    #[must_use]
    pub fn findings(&self) -> &[CanonicalFinding] {
        &self.findings
    }
}

/// Performs deterministic fixed-point semantic analysis over one PSM.
///
/// # Errors
///
/// Returns [`SemanticAnalysisError`] only when canonical model/finding
/// construction fails. Unsupported program semantics remain explicit coverage.
pub fn analyze_program_domains(
    psm: &ProgramSemanticModel,
    contracts: &ResolvedFunctionContracts,
    standard_edition: &str,
) -> Result<SemanticAnalysisEvaluation, SemanticAnalysisError> {
    analyze_with_command_domains(psm, contracts, standard_edition, None)
}

pub(crate) fn analyze_with_command_domains(
    psm: &ProgramSemanticModel,
    contracts: &ResolvedFunctionContracts,
    standard_edition: &str,
    commands: Option<&NativePointerObservations>,
) -> Result<SemanticAnalysisEvaluation, SemanticAnalysisError> {
    let context = AnalysisContext::new(psm, contracts);
    let (outputs, fixed_point_iterations) = context.derive_fixed_point();
    assemble_program_domains(
        psm,
        contracts,
        standard_edition,
        &context,
        &outputs,
        fixed_point_iterations,
        commands,
    )
}

/// Uses owner-local exact inputs to replay or rebuild synchronous domain units.
///
/// Missing prior rounds execute the same interpreter through the current global
/// stop. Final diagnostics, headers and findings always use current inputs.
///
/// # Errors
/// Returns the same construction errors as [`analyze_program_domains`].
pub fn analyze_program_domains_prepared(
    psm: &ProgramSemanticModel,
    contracts: &ResolvedFunctionContracts,
    standard_edition: &str,
    previous: Option<&SemanticAnalysisPreparation>,
) -> Result<
    (
        SemanticAnalysisEvaluation,
        SemanticAnalysisPreparation,
        SemanticPreparationWork,
    ),
    SemanticAnalysisError,
> {
    analyze_program_domains_prepared_with_retention(
        psm,
        contracts,
        standard_edition,
        previous,
        PreparationRetention::default(),
    )
}

/// Performs prepared evaluation within explicit operational retention limits.
///
/// # Errors
/// Returns the same construction errors as [`analyze_program_domains`].
pub fn analyze_program_domains_prepared_with_retention(
    psm: &ProgramSemanticModel,
    contracts: &ResolvedFunctionContracts,
    standard_edition: &str,
    previous: Option<&SemanticAnalysisPreparation>,
    retention: PreparationRetention,
) -> Result<
    (
        SemanticAnalysisEvaluation,
        SemanticAnalysisPreparation,
        SemanticPreparationWork,
    ),
    SemanticAnalysisError,
> {
    let context = AnalysisContext::new(psm, contracts);
    let (outputs, iterations, preparation, mut work) =
        context.derive_prepared_fixed_point(psm, previous, retention)?;
    let evaluation = assemble_program_domains(
        psm,
        contracts,
        standard_edition,
        &context,
        &outputs,
        iterations,
        None,
    )?;
    work.final_summaries_rebuilt = context.symbols.len();
    Ok((evaluation, preparation, work))
}

fn assemble_program_domains(
    psm: &ProgramSemanticModel,
    contracts: &ResolvedFunctionContracts,
    standard_edition: &str,
    context: &AnalysisContext<'_>,
    outputs: &BTreeMap<String, SemanticDomain>,
    fixed_point_iterations: usize,
    commands: Option<&NativePointerObservations>,
) -> Result<SemanticAnalysisEvaluation, SemanticAnalysisError> {
    let mut state = AnalysisState::default();
    let mut summaries = context
        .symbols
        .values()
        .map(|symbol| context.summarize(symbol, outputs, &mut state))
        .collect::<Vec<_>>();
    let mut explanations = state.check_native_returns(psm, contracts);
    state.check_receiver_dereferences(psm, contracts);
    let command_coverage = commands.map(|report| state.check_command_pointers(report));
    summaries.sort();
    state.checks.sort();
    state.checks.dedup();
    state.violations.sort();
    state
        .violations
        .dedup_by(|left, right| left.fingerprint == right.fingerprint);
    let recursive_components = psm
        .call_topology()
        .strongly_connected_components()
        .iter()
        .filter(|component| component.is_recursive())
        .count();
    let interprocedural_transfers = psm
        .value_transfers()
        .iter()
        .filter(|transfer| {
            matches!(
                transfer.kind(),
                ValueTransferKind::ArgumentToParameter | ValueTransferKind::ReturnToConsumer
            )
        })
        .count();
    let coverage = aggregate_coverage(
        &summaries,
        contracts.len()
            + contracts
                .native_returns
                .keys()
                .filter(|id| contracts.get(id).is_none())
                .count(),
        fixed_point_iterations,
        recursive_components,
        interprocedural_transfers,
        &state,
    );
    let model = SemanticAnalysisModel {
        digest_memo: crate::program_semantics::ModelDigestMemo::default(),
        schema: SEMANTIC_ANALYSIS_SCHEMA.into(),
        schema_version: SEMANTIC_ANALYSIS_SCHEMA_VERSION,
        semantic_version: if commands.is_some() {
            COMMAND_DOMAIN_VERSION
        } else if state
            .checks
            .iter()
            .any(|check| check.provenance.derivation == NATIVE_RECEIVER_PRESENT)
        {
            RECEIVER_DOMAIN_VERSION
        } else {
            SEMANTIC_ANALYSIS_VERSION
        }
        .into(),
        project_id: psm.project_id().map(str::to_owned),
        psm_digest: psm.digest().map_err(SemanticAnalysisError::Serialization)?,
        function_contract_digest: contracts.digest().into(),
        summaries,
        checks: state.checks,
        violations: state.violations,
        coverage,
        unsupported_semantics: UNSUPPORTED_SEMANTICS
            .iter()
            .map(|value| (*value).into())
            .chain(command_coverage.as_ref().map(CommandCoverage::detail))
            .collect(),
        provenance: SemanticAnalysisProvenance {
            psm_authority: "canonical_program_semantic_model_v1".into(),
            function_contract_authority: "distributed_function_contract_v1".into(),
            interpretation: "deterministic_abstract_interpretation_fixed_point".into(),
        },
    };
    let findings = model
        .violations
        .iter()
        .map(|violation| {
            finding_from_violation(
                violation,
                standard_edition,
                contracts,
                explanations.remove(&violation.producer_symbol),
            )
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(SemanticAnalysisEvaluation {
        command_coverage,
        model,
        findings,
    })
}

fn prepared_domain_digest(value: &impl Serialize) -> Result<String, SemanticAnalysisError> {
    Ok(format!(
        "sha256:{:x}",
        Sha256::digest(serde_json::to_vec(value).map_err(SemanticAnalysisError::Serialization)?,)
    ))
}

fn domain_round_charge(domain: &SemanticDomain) -> usize {
    serde_json::to_vec(domain)
        .expect("domain serializes")
        .len()
        .saturating_mul(8)
        .saturating_add(512)
}

fn invalidate_domain_dependents(edges: &BTreeSet<(String, String)>, dirty: &mut BTreeSet<String>) {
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

#[derive(Clone, Copy)]
enum BodySubject<'a> {
    Governed(&'a ExecutableSymbol),
    Native(&'a NativeScalarBody),
}

impl<'a> BodySubject<'a> {
    fn id(self) -> &'a str {
        match self {
            Self::Governed(symbol) => symbol.id(),
            Self::Native(body) => body.binding(),
        }
    }

    fn return_type(self) -> &'a str {
        match self {
            Self::Governed(symbol) => symbol.return_type().type_id(),
            Self::Native(body) => native_type_id(body.result()),
        }
    }

    fn is_parameter(self, name: &str) -> bool {
        match self {
            Self::Governed(symbol) => symbol
                .parameters()
                .iter()
                .any(|parameter| parameter.name() == name),
            Self::Native(body) => body
                .parameters()
                .iter()
                .any(|(parameter, _)| parameter == name),
        }
    }
}

pub(crate) const NATIVE_BOOL: &str = "native_scalar:bool";
const NATIVE_GO_INT64: &str = "native_scalar:go:int64";
const NATIVE_PYTHON_LITERAL: &str = "native_scalar:python:bounded_integer_literal";
const NATIVE_PYTHON_INTEGER: &str = "native_scalar:python:bounded_integer";

const fn native_type_id(scalar: NativeScalar) -> &'static str {
    match scalar {
        NativeScalar::Bool => NATIVE_BOOL,
        NativeScalar::SignedI64 => NATIVE_GO_INT64,
        NativeScalar::IntegerLiteral => NATIVE_PYTHON_LITERAL,
        NativeScalar::PythonBoundedInteger => NATIVE_PYTHON_INTEGER,
    }
}

fn native_scalar_domain(scalar: NativeScalar) -> SemanticDomain {
    let type_id = native_type_id(scalar);
    let (min, max) = match scalar {
        NativeScalar::Bool => return SemanticDomain::boolean(type_id, [false, true]),
        NativeScalar::SignedI64 => (i128::from(i64::MIN), i128::from(i64::MAX)),
        NativeScalar::IntegerLiteral => (i128::from(i32::MIN), i128::from(i32::MAX)),
        NativeScalar::PythonBoundedInteger => (i128::MIN, i128::MAX),
    };
    SemanticDomain::integer(
        type_id,
        [IntegerInterval::new(min, max).expect("native scalar limits are ordered")],
        [],
    )
}

fn native_domain_for_type(type_id: &str) -> Option<SemanticDomain> {
    let scalar = match type_id {
        NATIVE_BOOL => NativeScalar::Bool,
        NATIVE_GO_INT64 => NativeScalar::SignedI64,
        NATIVE_PYTHON_LITERAL => NativeScalar::IntegerLiteral,
        NATIVE_PYTHON_INTEGER => NativeScalar::PythonBoundedInteger,
        _ => return None,
    };
    Some(native_scalar_domain(scalar))
}

/// Infers a conservative result domain for one admitted first-order native body.
///
/// This executes the existing Program Semantics domain interpreter against the
/// pinned scalar input premises. It returns an upper bound, without inferring
/// runtime reachability, contract compliance or certification. No domain is
/// exposed if there is a residual fall-through path or opaque result.
#[must_use]
pub fn infer_native_scalar_output(body: &NativeScalarBody) -> Option<SemanticDomain> {
    let context = native_analysis_context(body);
    interpret_native_body(body, &context, native_parameter_domains(body))
}

fn native_parameter_domains(body: &NativeScalarBody) -> BTreeMap<String, SemanticDomain> {
    body.parameters()
        .iter()
        .map(|(name, scalar)| (name.clone(), native_scalar_domain(*scalar)))
        .collect()
}

/// Exact decimal representation of an inferred native scalar upper bound.
///
/// The representation is safe for canonical JSON even when an integer
/// endpoint is larger than the interoperable JSON number range.
#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NativeScalarOutputBound {
    /// Finite Boolean upper bound under the admitted premises.
    Boolean {
        /// The retained native Boolean type identity.
        type_id: String,
        /// All possible represented Boolean values in canonical order.
        values: Vec<bool>,
    },
    /// Conservative represented integer union with any known exclusions.
    Integer {
        /// The exact native integer type identity.
        type_id: String,
        /// Sorted ranges represented as decimal strings.
        intervals: Vec<NativeDecimalInterval>,
        /// Exact excluded values represented as canonical decimal strings.
        excluded: Vec<String>,
    },
}

/// One inclusive decimal interval in a native result bound.
#[derive(Debug, Serialize)]
pub struct NativeDecimalInterval {
    min: String,
    max: String,
}

impl NativeScalarOutputBound {
    /// Projects a typed inferred domain without altering the underlying semantic bound.
    #[must_use]
    pub fn from_inference(scalar: NativeScalar, domain: &SemanticDomain) -> Option<Self> {
        if scalar == NativeScalar::IntegerLiteral {
            return None;
        }
        Self::from_static_bound(scalar, domain)
    }

    fn from_static_bound(scalar: NativeScalar, domain: &SemanticDomain) -> Option<Self> {
        if domain.type_id() != native_type_id(scalar) {
            return None;
        }
        match (scalar, domain) {
            (NativeScalar::Bool, SemanticDomain::Boolean { type_id, values }) => {
                Some(Self::Boolean {
                    type_id: type_id.clone(),
                    values: values.clone(),
                })
            }
            (
                NativeScalar::SignedI64
                | NativeScalar::IntegerLiteral
                | NativeScalar::PythonBoundedInteger,
                SemanticDomain::Integer {
                    type_id,
                    intervals,
                    excluded,
                },
            ) => {
                let decimal = |value: i128| {
                    if scalar == NativeScalar::SignedI64 && i64::try_from(value).is_err() {
                        return None;
                    }
                    Some(value.to_string())
                };
                let intervals = intervals
                    .iter()
                    .map(|interval| {
                        Some(NativeDecimalInterval {
                            min: decimal(interval.lower())?,
                            max: decimal(interval.upper())?,
                        })
                    })
                    .collect::<Option<Vec<_>>>()?;
                let excluded = excluded
                    .iter()
                    .copied()
                    .map(decimal)
                    .collect::<Option<Vec<_>>>()?;
                Some(Self::Integer {
                    type_id: type_id.clone(),
                    intervals,
                    excluded,
                })
            }
            _ => None,
        }
    }
}

/// Original-source semantic analysis for the ordinary Rust and selected native bodies.
#[derive(Debug)]
pub struct ComposedProgramDomainAnalysis<'a> {
    program: ComposedProgramSemanticModel<'a>,
    rust: SemanticAnalysisEvaluation,
    native: Vec<NativeCallableDomain<'a>>,
}

impl<'a> ComposedProgramDomainAnalysis<'a> {
    pub(crate) fn new(
        program: ComposedProgramSemanticModel<'a>,
        rust: SemanticAnalysisEvaluation,
    ) -> Self {
        let native = program
            .native_program()
            .callables()
            .map(NativeCallableDomain::analyze)
            .collect();
        Self {
            program,
            rust,
            native,
        }
    }

    /// Returns the exact program that supplied both domain analyses.
    #[must_use]
    pub const fn program(&self) -> &ComposedProgramSemanticModel<'a> {
        &self.program
    }

    /// Returns the existing Rust domain analysis for the ordinary model.
    #[must_use]
    pub const fn rust(&self) -> &SemanticAnalysisEvaluation {
        &self.rust
    }

    /// Returns one result for each originally selected native slot in canonical order.
    #[must_use]
    pub fn native(&self) -> &[NativeCallableDomain<'a>] {
        &self.native
    }
}

/// An observed static return bound for one admitted callable under its input scope.
#[derive(Debug, Serialize)]
pub struct NativeCallableDomain<'a> {
    slot_ref: &'a str,
    body_occurrence: &'a str,
    parameters: &'a [(String, NativeScalar)],
    result_scope: NativeScalar,
    outcome: NativeReturnBound,
}

#[derive(Debug, Serialize)]
#[serde(tag = "status", rename_all = "SCREAMING_SNAKE_CASE")]
enum NativeReturnBound {
    StaticUpperBound { bound: NativeScalarOutputBound },
    Unresolved,
}

impl<'a> NativeCallableDomain<'a> {
    fn analyze(link: &'a LinkedNativeCallable) -> Self {
        let body = link.body();
        let outcome = infer_native_scalar_output(body)
            .filter(|domain| !domain.is_bottom())
            .and_then(|domain| NativeScalarOutputBound::from_static_bound(body.result(), &domain))
            .map_or(NativeReturnBound::Unresolved, |bound| {
                NativeReturnBound::StaticUpperBound { bound }
            });
        Self {
            slot_ref: link.slot_ref(),
            body_occurrence: body.binding(),
            parameters: body.parameters(),
            result_scope: body.result(),
            outcome,
        }
    }

    /// Returns this callable's exact occurrence in the composed model.
    #[must_use]
    pub const fn body_occurrence(&self) -> &'a str {
        self.body_occurrence
    }

    /// Returns a singleton Boolean bound for a closed zero-parameter body.
    #[must_use]
    pub fn constant_boolean_return(&self) -> Option<bool> {
        if let Some(NativeScalarOutputBound::Boolean { values, .. }) = self.result_bound()
            && self.parameters.is_empty()
            && let [value] = values.as_slice()
        {
            return Some(*value);
        }
        None
    }

    /// Returns the static upper bound if the admitted analysis established one.
    #[must_use]
    pub const fn result_bound(&self) -> Option<&NativeScalarOutputBound> {
        match &self.outcome {
            NativeReturnBound::StaticUpperBound { bound } => Some(bound),
            NativeReturnBound::Unresolved => None,
        }
    }
}

fn exact_native_bool(domain: SemanticDomain) -> Option<bool> {
    match domain {
        SemanticDomain::Boolean { type_id, values } if type_id == NATIVE_BOOL => {
            match values.as_slice() {
                [result] => Some(*result),
                _ => None,
            }
        }
        _ => None,
    }
}

fn native_analysis_context(body: &NativeScalarBody) -> AnalysisContext<'_> {
    AnalysisContext {
        contracts: None,
        symbols: BTreeMap::new(),
        types: BTreeMap::new(),
        bodies: BTreeMap::new(),
        local_types: body
            .locals()
            .iter()
            .chain(body.parameters())
            .map(|(name, scalar)| ((body.binding(), name.as_str()), native_type_id(*scalar)))
            .collect(),
        calls_by_caller: BTreeMap::new(),
        native_call_tables: None,
    }
}

#[derive(Clone, Copy)]
pub(crate) enum NativeGuardProof {
    Closed(bool),
    Local(bool),
}

impl NativeGuardProof {
    pub(crate) const fn value(self) -> bool {
        match self {
            Self::Closed(value) | Self::Local(value) => value,
        }
    }
}

/// Reuses the scalar interpreter to observe guard values of an admitted local body.
/// A local value applies when that exact guard is reached under the declared inputs.
pub(crate) fn native_control_guards(
    body: &NativeScalarBody,
) -> BTreeMap<ProgramProvenance, NativeGuardProof> {
    let context = native_analysis_context(body);
    let mut guards = native_constant_guards(body, &context)
        .into_iter()
        .map(|(location, value)| (location, NativeGuardProof::Closed(value)))
        .collect::<BTreeMap<_, _>>();
    if !body.bound_calls().is_empty() {
        return guards;
    }
    let subject = BodySubject::Native(body);
    let initial = Environment {
        values: native_parameter_domains(body),
        reachable: true,
        unsupported_pattern_reachability: false,
    };
    let mut state = AnalysisState {
        native_guard_values: Some(BTreeMap::new()),
        ..AnalysisState::default()
    };
    let _remainder = context.interpret_statements(
        subject,
        body.body().statements(),
        initial,
        &BTreeMap::new(),
        &mut state,
        &mut SemanticDomain::bottom(subject.return_type()),
    );
    if !state.native_call_unresolved
        && !state.native_integer_unresolved
        && state.checks.is_empty()
        && state.exceptional.is_empty()
    {
        for (location, value) in state.native_guard_values.into_iter().flatten() {
            if let Some(value) = value {
                guards
                    .entry(location)
                    .or_insert(NativeGuardProof::Local(value));
            }
        }
    }
    guards
}

/// Reuses exact scalar expression transfer for closed, side-effect-free native guards.
///
/// An unsupported, nonconstant, or ambiguously located guard supplies no proof.
/// The result addresses only typed source expressions under the admitted body
/// premises. It does not establish runtime execution or general reachability.
fn native_constant_guards(
    body: &NativeScalarBody,
    context: &AnalysisContext<'_>,
) -> BTreeMap<ProgramProvenance, bool> {
    let environment = Environment {
        values: BTreeMap::new(),
        reachable: true,
        unsupported_pattern_reachability: false,
    };
    let outputs = BTreeMap::new();
    let mut pending = body.body().statements().iter().collect::<Vec<_>>();
    let mut guards = BTreeMap::new();
    while let Some(statement) = pending.pop() {
        let ProgramStatement::If {
            condition,
            then_branch,
            else_branch,
            provenance,
        } = statement
        else {
            continue;
        };
        pending.extend(then_branch);
        pending.extend(else_branch);
        let proven = if supported_native_guard(condition, false) {
            evaluate_native_guard(context, body, condition, provenance, &environment, &outputs)
        } else {
            None
        };
        guards
            .entry(provenance.clone())
            .and_modify(|slot| *slot = None)
            .or_insert(proven);
    }
    guards
        .into_iter()
        .filter_map(|(source, value)| value.map(|value| (source, value)))
        .collect()
}

fn evaluate_native_guard(
    context: &AnalysisContext<'_>,
    body: &NativeScalarBody,
    expression: &ProgramExpression,
    provenance: &ProgramProvenance,
    environment: &Environment,
    outputs: &BTreeMap<String, SemanticDomain>,
) -> Option<bool> {
    let mut state = AnalysisState::default();
    let value = context.evaluate_expression(
        BodySubject::Native(body),
        expression,
        Some(NATIVE_BOOL),
        environment,
        outputs,
        &mut state,
        provenance,
    );
    if !state.native_call_unresolved
        && !state.native_integer_unresolved
        && state.checks.is_empty()
        && state.exceptional.is_empty()
    {
        exact_native_bool(value)
    } else {
        None
    }
}

fn supported_native_guard(expression: &ProgramExpression, local: bool) -> bool {
    match expression {
        ProgramExpression::Boolean { .. } | ProgramExpression::Integer { .. } => true,
        ProgramExpression::Binding { .. } => local,
        ProgramExpression::Unary { operator, value } => {
            operator == "!" && supported_native_guard(value, local)
        }
        ProgramExpression::Binary {
            operator,
            left,
            right,
        } => {
            matches!(operator.as_str(), "==" | "!=" | "<" | "<=" | ">" | ">=")
                && supported_native_guard(left, local)
                && supported_native_guard(right, local)
        }
        _ => false,
    }
}

fn interpret_native_body(
    body: &NativeScalarBody,
    context: &AnalysisContext<'_>,
    values: BTreeMap<String, SemanticDomain>,
) -> Option<SemanticDomain> {
    if !body.bound_calls().is_empty() && context.native_call_tables.is_none() {
        return None;
    }
    let subject = BodySubject::Native(body);
    let environment = Environment {
        values,
        reachable: true,
        unsupported_pattern_reachability: false,
    };
    let mut output = SemanticDomain::bottom(subject.return_type());
    let mut state = AnalysisState::default();
    let remainder = context.interpret_statements(
        subject,
        body.body().statements(),
        environment,
        &BTreeMap::new(),
        &mut state,
        &mut output,
    );
    if remainder.reachable
        || state.native_call_unresolved
        || state.native_integer_unresolved
        || state.native_abrupt_path
        || !state.checks.is_empty()
        || !state.exceptional.is_empty()
        || !matches!(
            output,
            SemanticDomain::Boolean { .. } | SemanticDomain::Integer { .. }
        )
    {
        return None;
    }
    Some(output)
}

/// Comparison of a bounded native return against an independently supplied Boolean.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeBooleanReturn {
    /// Every result in the established bound is the required value.
    MatchesRequiredValue,
    /// The nonempty established bound excludes the required value.
    ExcludesRequiredValue,
    /// The available static body does not establish either comparison.
    Unresolved,
}

/// Compares the return bound of an admitted zero-argument native Boolean body.
///
/// The comparison describes the admitted lexical declaration under its static
/// premises. The caller must independently resolve authored identity, source
/// ownership and authority before using it for project inspection.
#[must_use]
pub fn compare_native_boolean_return(
    body: &NativeScalarBody,
    required: bool,
) -> NativeBooleanReturn {
    if !body.parameters().is_empty() || body.result() != NativeScalar::Bool {
        return NativeBooleanReturn::Unresolved;
    }
    let Some(observed) = infer_native_scalar_output(body) else {
        return NativeBooleanReturn::Unresolved;
    };
    if observed.is_bottom() {
        return NativeBooleanReturn::Unresolved;
    }

    let expected = SemanticDomain::boolean(NATIVE_BOOL, [required]);
    if observed.is_subset_of(&expected) {
        NativeBooleanReturn::MatchesRequiredValue
    } else if observed.intersection(&expected).is_bottom() {
        NativeBooleanReturn::ExcludesRequiredValue
    } else {
        NativeBooleanReturn::Unresolved
    }
}

struct AnalysisContext<'a> {
    contracts: Option<&'a ResolvedFunctionContracts>,
    symbols: BTreeMap<&'a str, &'a ExecutableSymbol>,
    types: BTreeMap<&'a str, &'a ProgramType>,
    bodies: BTreeMap<&'a str, &'a ProgramBody>,
    local_types: BTreeMap<(&'a str, &'a str), &'a str>,
    calls_by_caller: BTreeMap<&'a str, Vec<&'a ProgramCall>>,
    native_call_tables: Option<&'a BTreeMap<&'a str, &'a [bool]>>,
}

impl<'a> AnalysisContext<'a> {
    fn new(psm: &'a ProgramSemanticModel, contracts: &'a ResolvedFunctionContracts) -> Self {
        let symbols = psm
            .symbols()
            .iter()
            .map(|symbol| (symbol.id(), symbol))
            .collect();
        let types = psm
            .types()
            .iter()
            .map(|value| (value.id(), value))
            .collect();
        let bodies = psm
            .bodies()
            .iter()
            .map(|body| (body.symbol(), body))
            .collect();
        let local_types = psm
            .value_transfers()
            .iter()
            .filter(|transfer| {
                matches!(
                    transfer.kind(),
                    ValueTransferKind::ParameterToBinding
                        | ValueTransferKind::ExpressionToBinding
                        | ValueTransferKind::Assignment
                )
            })
            .filter_map(|transfer| {
                transfer.consumer().static_type().map(|type_id| {
                    (
                        (transfer.consumer().symbol(), transfer.consumer().name()),
                        type_id,
                    )
                })
            })
            .collect();
        let mut calls_by_caller: BTreeMap<&str, Vec<&ProgramCall>> = BTreeMap::new();
        // Preserve original call order and duplicates for identical first-match resolution.
        for call in psm.calls() {
            calls_by_caller.entry(call.caller()).or_default().push(call);
        }
        Self {
            contracts: Some(contracts),
            symbols,
            types,
            bodies,
            local_types,
            calls_by_caller,
            native_call_tables: None,
        }
    }

    fn calls_for(&self, caller: &str) -> &[&'a ProgramCall] {
        self.calls_by_caller.get(caller).map_or(&[], Vec::as_slice)
    }

    fn contract(&self, symbol: &str) -> Option<&'a FunctionContract> {
        self.contracts.and_then(|contracts| contracts.get(symbol))
    }

    fn static_domain(&self, type_id: &str) -> SemanticDomain {
        self.types.get(type_id).map_or_else(
            || {
                if self.contracts.is_none()
                    && let Some(domain) = native_domain_for_type(type_id)
                {
                    return domain;
                }
                SemanticDomain::Top {
                    type_id: type_id.into(),
                }
            },
            |value| SemanticDomain::from_static_type(type_id, value.semantic()),
        )
    }

    fn contract_input_domains(
        &self,
        symbol: &ExecutableSymbol,
    ) -> BTreeMap<String, SemanticDomain> {
        let contract = self.contract(symbol.id());
        symbol
            .parameters()
            .iter()
            .map(|parameter| {
                let full = self.static_domain(parameter.parameter_type().type_id());
                let domain = contract
                    .and_then(|contract| {
                        contract
                            .requires()
                            .iter()
                            .find(|requirement| requirement.parameter() == parameter.name())
                    })
                    .and_then(|requirement| {
                        self.types
                            .get(parameter.parameter_type().type_id())
                            .and_then(|type_fact| {
                                function_contract::resolve_domain(requirement.domain(), type_fact)
                                    .ok()
                            })
                    })
                    .unwrap_or(full);
                (parameter.name().into(), domain)
            })
            .collect()
    }

    fn contract_output_domain(&self, symbol: &ExecutableSymbol) -> Option<SemanticDomain> {
        let guarantee = self.contract(symbol.id())?.return_guarantee()?;
        let type_fact = self.types.get(symbol.return_type().type_id())?;
        function_contract::resolve_domain(guarantee.domain(), type_fact).ok()
    }

    fn derive_fixed_point(&self) -> (BTreeMap<String, SemanticDomain>, usize) {
        let mut outputs = self.initial_outputs();
        for iteration in 1..=fixed_point_iteration_limit() {
            let mut changed = false;
            let mut next = outputs.clone();
            for symbol in self.symbols.values() {
                let previous = outputs.get(symbol.id()).expect("initialized symbol");
                let joined = self.derive_symbol_round(symbol, &outputs, iteration);
                if &joined != previous {
                    next.insert(symbol.id().into(), joined);
                    changed = true;
                }
            }
            outputs = next;
            if !changed {
                return (outputs, iteration);
            }
        }
        (outputs, fixed_point_iteration_limit())
    }

    fn initial_outputs(&self) -> BTreeMap<String, SemanticDomain> {
        self.symbols
            .values()
            .map(|symbol| {
                let output = if self.bodies.contains_key(symbol.id()) {
                    SemanticDomain::bottom(symbol.return_type().type_id())
                } else {
                    self.static_domain(symbol.return_type().type_id())
                };
                (symbol.id().into(), output)
            })
            .collect()
    }

    fn derive_symbol_round(
        &self,
        symbol: &ExecutableSymbol,
        outputs: &BTreeMap<String, SemanticDomain>,
        iteration: usize,
    ) -> SemanticDomain {
        let mut discarded = AnalysisState::default();
        let inferred = self.interpret_symbol(symbol, outputs, &mut discarded);
        let previous = outputs.get(symbol.id()).expect("initialized symbol");
        if iteration > WIDEN_AFTER_ITERATION {
            previous.widen(&inferred)
        } else {
            previous.join(&inferred)
        }
    }

    #[allow(clippy::too_many_lines)]
    fn derive_prepared_fixed_point(
        &self,
        psm: &ProgramSemanticModel,
        previous: Option<&SemanticAnalysisPreparation>,
        retention: PreparationRetention,
    ) -> Result<
        (
            BTreeMap<String, SemanticDomain>,
            usize,
            SemanticAnalysisPreparation,
            SemanticPreparationWork,
        ),
        SemanticAnalysisError,
    > {
        // Transfers and contract-domain resolution consume type identity and
        // shape. Aggregate source spellings are not inputs to those functions;
        // changing an unrelated literal must not invalidate every trajectory.
        let type_shapes = self
            .types
            .iter()
            .map(|(id, value)| (*id, value.semantic()))
            .collect::<BTreeMap<_, _>>();
        let binding_digest = prepared_domain_digest(&(
            psm.program_context(),
            &type_shapes,
            self.contracts
                .expect("governed preparation requires a resolved Function Contract set")
                .digest(),
        ))?;
        let symbols = self
            .symbols
            .keys()
            .map(|id| (*id).to_owned())
            .collect::<BTreeSet<_>>();
        let edges = psm
            .calls()
            .iter()
            .filter(|call| call.state() == CallResolutionState::ResolvedStatic)
            .filter_map(|call| {
                call.callee()
                    .map(|callee| (call.caller().to_owned(), callee.to_owned()))
            })
            .collect::<BTreeSet<_>>();
        let mut work = SemanticPreparationWork::default();
        let mut accounted_bytes = binding_digest.len().saturating_mul(8).saturating_add(512);
        for id in &symbols {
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
            let (outputs, iterations) = self.derive_fixed_point();
            work.full_reevaluation_required = true;
            work.fallback_reasons.push("domain_retention_limit".into());
            work.rebuilt_domain_rounds = self.symbols.len().saturating_mul(iterations);
            work.rebuilt_scc_rounds = psm
                .call_topology()
                .strongly_connected_components()
                .len()
                .saturating_mul(iterations);
            return Ok((
                outputs,
                iterations,
                SemanticAnalysisPreparation::default(),
                work,
            ));
        }
        if let Some(previous) = previous {
            if previous.binding_digest != binding_digest {
                work.fallback_reasons
                    .push("domain_binding_environment_changed".into());
            }
            if previous.symbols != symbols {
                work.fallback_reasons
                    .push("domain_symbol_inventory_changed".into());
            }
            if previous.edges != edges {
                work.fallback_reasons
                    .push("domain_call_topology_changed".into());
            }
        }
        work.full_reevaluation_required = !work.fallback_reasons.is_empty();
        let reusable = previous.filter(|_| !work.full_reevaluation_required);
        let mut outputs = self.initial_outputs();
        let mut units = BTreeMap::new();
        let mut retained_units = BTreeSet::new();
        let mut retained_rounds = 0;
        let mut retention_limited = false;
        let mut dirty = BTreeSet::new();
        let mut local_types_by_owner: BTreeMap<&str, Vec<(&str, &str)>> = BTreeMap::new();
        for ((owner, name), type_id) in &self.local_types {
            local_types_by_owner
                .entry(owner)
                .or_default()
                .push((name, type_id));
        }
        for symbol in self.symbols.values() {
            let input_digest = prepared_domain_digest(&(
                symbol,
                self.bodies.get(symbol.id()),
                self.calls_for(symbol.id()),
                local_types_by_owner.get(symbol.id()),
            ))?;
            let cached = reusable
                .and_then(|previous| previous.units.get(symbol.id()))
                .filter(|unit| unit.input_digest == input_digest);
            if cached.is_none() {
                dirty.insert(symbol.id().to_owned());
            }
            units.insert(
                symbol.id().to_owned(),
                PreparedDomainUnit {
                    input_digest,
                    rounds: Vec::new(),
                },
            );
        }
        invalidate_domain_dependents(&edges, &mut dirty);
        // A provider change invalidates every round of all reverse dependents.
        for (id, unit) in &mut units {
            let metadata_charge = (id.len() + unit.input_digest.len())
                .saturating_mul(8)
                .saturating_add(256);
            if accounted_bytes.saturating_add(metadata_charge) > retention.max_accounted_bytes {
                retention_limited = true;
                continue;
            }
            accounted_bytes += metadata_charge;
            retained_units.insert(id.clone());
            let cached = reusable
                .and_then(|previous| previous.units.get(id))
                .filter(|_| !dirty.contains(id));
            if let Some(cached) = cached {
                for value in &cached.rounds {
                    if retained_rounds >= retention.max_round_values {
                        retention_limited = true;
                        break;
                    }
                    let charge = domain_round_charge(value);
                    if accounted_bytes.saturating_add(charge) > retention.max_accounted_bytes {
                        retention_limited = true;
                        break;
                    }
                    accounted_bytes += charge;
                    retained_rounds += 1;
                    unit.rounds.push(Arc::clone(value));
                }
            } else if retained_rounds < retention.max_round_values {
                let charge = domain_round_charge(&outputs[id]);
                if accounted_bytes.saturating_add(charge) <= retention.max_accounted_bytes {
                    accounted_bytes += charge;
                    retained_rounds += 1;
                    unit.rounds.push(Arc::new(outputs[id].clone()));
                } else {
                    retention_limited = true;
                }
            } else {
                retention_limited = true;
            }
        }
        for iteration in 1..=fixed_point_iteration_limit() {
            let mut changed = false;
            let mut next = outputs.clone();
            let mut rebuilt = BTreeSet::new();
            for symbol in self.symbols.values() {
                let previous = outputs
                    .get(symbol.id())
                    .expect("every PSM symbol has an initialized summary");
                let unit = units.get_mut(symbol.id()).expect("prepared symbol");
                let joined = if let Some(value) = unit.rounds.get(iteration) {
                    work.reused_domain_rounds += 1;
                    value.as_ref().clone()
                } else {
                    work.rebuilt_domain_rounds += 1;
                    if reusable.is_some() && !dirty.contains(symbol.id()) {
                        work.extended_domain_rounds += 1;
                    }
                    rebuilt.insert(symbol.id().to_owned());
                    let value = self.derive_symbol_round(symbol, &outputs, iteration);
                    if retained_units.contains(symbol.id())
                        && unit.rounds.len() == iteration
                        && retained_rounds < retention.max_round_values
                    {
                        let charge = domain_round_charge(&value);
                        if accounted_bytes.saturating_add(charge) <= retention.max_accounted_bytes {
                            accounted_bytes += charge;
                            retained_rounds += 1;
                            unit.rounds.push(Arc::new(value.clone()));
                        } else {
                            retention_limited = true;
                        }
                    } else {
                        retention_limited = true;
                    }
                    value
                };
                if &joined != previous {
                    next.insert(symbol.id().into(), joined);
                    changed = true;
                }
            }
            for component in psm.call_topology().strongly_connected_components() {
                if component.symbols().iter().any(|id| rebuilt.contains(id)) {
                    work.rebuilt_scc_rounds += 1;
                } else {
                    work.reused_scc_rounds += 1;
                }
            }
            outputs = next;
            if !changed {
                units.retain(|id, _| retained_units.contains(id));
                if retention_limited {
                    work.fallback_reasons.push("domain_retention_limit".into());
                }
                return Ok((
                    outputs,
                    iteration,
                    SemanticAnalysisPreparation {
                        binding_digest,
                        symbols,
                        edges,
                        units,
                        accounted_bytes,
                    },
                    work,
                ));
            }
        }
        units.retain(|id, _| retained_units.contains(id));
        if retention_limited {
            work.fallback_reasons.push("domain_retention_limit".into());
        }
        Ok((
            outputs,
            fixed_point_iteration_limit(),
            SemanticAnalysisPreparation {
                binding_digest,
                symbols,
                edges,
                units,
                accounted_bytes,
            },
            work,
        ))
    }

    #[allow(clippy::too_many_lines)]
    fn summarize(
        &self,
        symbol: &ExecutableSymbol,
        outputs: &BTreeMap<String, SemanticDomain>,
        state: &mut AnalysisState,
    ) -> FunctionSemanticSummary {
        let input_domains = self.contract_input_domains(symbol);
        let start_checks = state.checks.len();
        let start_violations = state.violations.len();
        let inferred_output_domain = self.interpret_symbol(symbol, outputs, state);
        let authored_postcondition = self.contract_output_domain(symbol);
        let postcondition_proven = authored_postcondition
            .as_ref()
            .is_none_or(|required| inferred_output_domain.is_subset_of(required));
        let postcondition = if authored_postcondition.is_none() || inferred_output_domain.is_top() {
            AnalysisCoverageState::Unknown
        } else if postcondition_proven {
            AnalysisCoverageState::Proven
        } else {
            AnalysisCoverageState::Partial
        };
        if let Some(required) = &authored_postcondition {
            let provenance =
                symbol_provenance(symbol, "function_postcondition", vec![symbol.id().into()]);
            state.add_check(
                DomainCheckKind::FunctionPostcondition,
                symbol.id(),
                symbol.id(),
                inferred_output_domain.clone(),
                required.clone(),
                postcondition,
                provenance,
                vec![symbol.id().into(), "return".into()],
            );
        }
        let local_checks = &state.checks[start_checks..];
        let local_violation = state.violations.len() > start_violations;
        let unsupported = self.symbol_unsupported(symbol);
        let precondition_compatibility = coverage_for_checks(
            local_checks
                .iter()
                .filter(|check| check.kind == DomainCheckKind::CallPrecondition),
            local_violation,
            !unsupported.is_empty(),
        );
        let partial_operations = coverage_for_checks(
            local_checks.iter().filter(|check| {
                matches!(
                    check.kind,
                    DomainCheckKind::PartialOperation | DomainCheckKind::ImpossibleStateAssertion
                )
            }),
            local_violation,
            !unsupported.is_empty(),
        );
        let mut exceptional_outcomes = state
            .exceptional
            .get(symbol.id())
            .cloned()
            .unwrap_or_default();
        exceptional_outcomes.sort();
        exceptional_outcomes.dedup();
        let callees = self
            .calls_for(symbol.id())
            .iter()
            .copied()
            .filter(|call| call.caller() == symbol.id())
            .filter_map(ProgramCall::callee)
            .map(str::to_owned)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        FunctionSemanticSummary {
            symbol: symbol.id().into(),
            input_domains,
            authored_preconditions: self
                .contract(symbol.id())
                .map_or_else(Vec::new, |contract| {
                    contract
                        .requires()
                        .iter()
                        .map(|requirement| requirement.parameter().into())
                        .collect()
                }),
            inferred_output_domain,
            authored_postcondition,
            postcondition_proven,
            exceptional_outcomes,
            callees,
            unsupported_semantics: unsupported,
            coverage: FunctionCoverage {
                precondition_compatibility,
                postcondition,
                partial_operations,
                heap_alias_effects: AnalysisCoverageState::Unsupported,
                concurrency: AnalysisCoverageState::Unsupported,
            },
            provenance: vec![symbol_provenance(
                symbol,
                "function_summary",
                vec![symbol.id().into()],
            )],
        }
    }

    fn symbol_unsupported(&self, symbol: &ExecutableSymbol) -> Vec<String> {
        let mut unsupported = self
            .calls_for(symbol.id())
            .iter()
            .copied()
            .filter(|call| call.caller() == symbol.id())
            .filter_map(|call| match call.state() {
                CallResolutionState::DynamicDispatch => Some("dynamic_dispatch"),
                CallResolutionState::Unresolved => Some("unresolved_call_target"),
                CallResolutionState::Unsupported => Some("unsupported_call_semantics"),
                CallResolutionState::Invalid => Some("invalid_call_semantics"),
                CallResolutionState::ResolvedStatic | CallResolutionState::External => None,
            })
            .map(str::to_owned)
            .collect::<Vec<_>>();
        unsupported.sort();
        unsupported.dedup();
        unsupported
    }

    fn interpret_symbol(
        &self,
        symbol: &ExecutableSymbol,
        outputs: &BTreeMap<String, SemanticDomain>,
        state: &mut AnalysisState,
    ) -> SemanticDomain {
        let Some(body) = self.bodies.get(symbol.id()) else {
            return self.static_domain(symbol.return_type().type_id());
        };
        let environment = Environment {
            values: self.contract_input_domains(symbol),
            reachable: true,
            unsupported_pattern_reachability: false,
        };
        let mut output = SemanticDomain::bottom(symbol.return_type().type_id());
        self.interpret_statements(
            BodySubject::Governed(symbol),
            body.statements(),
            environment,
            outputs,
            state,
            &mut output,
        );
        if output.is_bottom()
            && matches!(
                self.types
                    .get(symbol.return_type().type_id())
                    .map(|value| value.semantic()),
                Some(SemanticType::Unit)
            )
        {
            return self.static_domain(symbol.return_type().type_id());
        }
        output
    }

    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::too_many_lines)]
    fn interpret_statements(
        &self,
        symbol: BodySubject<'_>,
        statements: &[ProgramStatement],
        mut environment: Environment,
        outputs: &BTreeMap<String, SemanticDomain>,
        state: &mut AnalysisState,
        output: &mut SemanticDomain,
    ) -> Environment {
        for statement in statements {
            if !environment.reachable {
                break;
            }
            // An opaque expression may mutate bindings or return early.
            // It cannot preserve a proof about a later return, even when
            // the opaque value is discarded or assigned to a local.
            if matches!(symbol, BodySubject::Governed(_))
                && matches!(
                    statement,
                    ProgramStatement::Let {
                        value: Some(ProgramExpression::Unsupported { .. }),
                        ..
                    } | ProgramStatement::Expression {
                        value: ProgramExpression::Unsupported { .. },
                        ..
                    } | ProgramStatement::Assign {
                        value: ProgramExpression::Unsupported { .. },
                        ..
                    } | ProgramStatement::If {
                        condition: ProgramExpression::Unsupported { .. },
                        ..
                    }
                )
            {
                *output = SemanticDomain::Top {
                    type_id: symbol.return_type().into(),
                };
                environment.values.clear();
            }
            match statement {
                ProgramStatement::Let {
                    pattern,
                    value,
                    provenance,
                } => {
                    if let Some(value) = value {
                        let expected = pattern_binding(pattern)
                            .and_then(|name| self.local_types.get(&(symbol.id(), name)).copied());
                        let domain = self.evaluate_expression(
                            symbol,
                            value,
                            expected,
                            &environment,
                            outputs,
                            state,
                            provenance,
                        );
                        bind_pattern(pattern, &domain, &mut environment);
                    }
                }
                ProgramStatement::Assign {
                    target,
                    value,
                    provenance,
                } => {
                    let expected = self
                        .local_types
                        .get(&(symbol.id(), target.as_str()))
                        .copied();
                    let domain = self.evaluate_expression(
                        symbol,
                        value,
                        expected,
                        &environment,
                        outputs,
                        state,
                        provenance,
                    );
                    if is_simple_binding(target) {
                        environment.values.insert(target.clone(), domain);
                    }
                }
                ProgramStatement::Expression { value, provenance } => {
                    let _ = self.evaluate_expression(
                        symbol,
                        value,
                        None,
                        &environment,
                        outputs,
                        state,
                        provenance,
                    );
                }
                ProgramStatement::AbruptExit { .. } => {
                    state.native_abrupt_path = true;
                    environment.reachable = false;
                }
                ProgramStatement::Return { value, provenance } => {
                    let domain = value.as_ref().map_or_else(
                        || self.static_domain(symbol.return_type()),
                        |value| {
                            self.evaluate_expression(
                                symbol,
                                value,
                                Some(symbol.return_type()),
                                &environment,
                                outputs,
                                state,
                                provenance,
                            )
                        },
                    );
                    *output = output.join(&domain);
                    environment.reachable = false;
                }
                ProgramStatement::If {
                    condition,
                    then_branch,
                    else_branch,
                    provenance,
                } => {
                    let (mut then_environment, mut else_environment) =
                        Self::refine_condition(condition, &environment);
                    let observed_guard = self.observe_native_guard(
                        symbol,
                        condition,
                        provenance,
                        &environment,
                        outputs,
                        state,
                    );
                    if let Some(value) = observed_guard {
                        then_environment.reachable &= value;
                        else_environment.reachable &= !value;
                    } else if matches!(symbol, BodySubject::Native(_))
                        && matches!(
                            condition,
                            ProgramExpression::Binary { .. }
                                | ProgramExpression::Call { .. }
                                | ProgramExpression::Unary { .. }
                        )
                        && let SemanticDomain::Boolean { values, .. } = self.evaluate_expression(
                            symbol,
                            condition,
                            Some(NATIVE_BOOL),
                            &environment,
                            outputs,
                            state,
                            provenance,
                        )
                    {
                        then_environment.reachable &= values.contains(&true);
                        else_environment.reachable &= values.contains(&false);
                    }
                    let then_result = self.interpret_statements(
                        symbol,
                        then_branch,
                        then_environment,
                        outputs,
                        state,
                        output,
                    );
                    let else_result = self.interpret_statements(
                        symbol,
                        else_branch,
                        else_environment,
                        outputs,
                        state,
                        output,
                    );
                    environment = then_result.join(&else_result);
                }
                ProgramStatement::Match {
                    value,
                    arms,
                    provenance,
                } => {
                    let source_domain = self.evaluate_expression(
                        symbol,
                        value,
                        None,
                        &environment,
                        outputs,
                        state,
                        provenance,
                    );
                    let binding = expression_binding(value);
                    let mut joined: Option<Environment> = None;
                    // An earlier unmodeled pattern can preempt selection of a later arm.
                    let mut unresolved_selection = environment.unsupported_pattern_reachability;
                    for arm in arms {
                        unresolved_selection |= contains_unsupported_pattern(arm.pattern());
                        let mut arm_environment = environment.clone();
                        arm_environment.unsupported_pattern_reachability = unresolved_selection;
                        let matched = domain_for_pattern(arm.pattern(), &source_domain);
                        if matched.is_bottom() {
                            arm_environment.reachable = false;
                        }
                        if let Some(binding) = binding {
                            arm_environment
                                .values
                                .insert(binding.into(), matched.clone());
                        }
                        bind_pattern(arm.pattern(), &matched, &mut arm_environment);
                        if let Some(guard) = arm.guard() {
                            arm_environment = Self::refine_condition(guard, &arm_environment).0;
                        }
                        let result = self.interpret_statements(
                            symbol,
                            arm.body(),
                            arm_environment,
                            outputs,
                            state,
                            output,
                        );
                        joined = Some(joined.map_or(result.clone(), |value| value.join(&result)));
                    }
                    environment = joined.unwrap_or_else(Environment::unreachable);
                }
                ProgramStatement::WhileLet {
                    pattern,
                    value,
                    body,
                    provenance,
                } => {
                    let mut loop_environment = environment.clone();
                    for iteration in 0..WIDEN_AFTER_ITERATION {
                        let source_domain = self.evaluate_expression(
                            symbol,
                            value,
                            None,
                            &loop_environment,
                            outputs,
                            state,
                            provenance,
                        );
                        let matched = domain_for_pattern(pattern, &source_domain);
                        let mut entered = loop_environment.clone();
                        entered.unsupported_pattern_reachability |=
                            contains_unsupported_pattern(pattern);
                        bind_pattern(pattern, &matched, &mut entered);
                        if matched.is_bottom() {
                            entered.reachable = false;
                        }
                        let next = self
                            .interpret_statements(symbol, body, entered, outputs, state, output);
                        let joined = if iteration + 1 == WIDEN_AFTER_ITERATION {
                            loop_environment.widen(&next)
                        } else {
                            loop_environment.join(&next)
                        };
                        if joined == loop_environment {
                            break;
                        }
                        loop_environment = joined;
                    }
                    environment = environment.join(&loop_environment);
                }
            }
        }
        environment
    }

    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::too_many_lines)]
    fn evaluate_expression(
        &self,
        symbol: BodySubject<'_>,
        expression: &ProgramExpression,
        expected_type: Option<&str>,
        environment: &Environment,
        outputs: &BTreeMap<String, SemanticDomain>,
        state: &mut AnalysisState,
        provenance: &ProgramProvenance,
    ) -> SemanticDomain {
        let fallback_type = expected_type.unwrap_or("type:unknown");
        match expression {
            ProgramExpression::Binding { name } => environment
                .values
                .get(name)
                .cloned()
                .unwrap_or_else(|| SemanticDomain::Top {
                    type_id: fallback_type.into(),
                }),
            ProgramExpression::Boolean { value } => {
                let type_id = match symbol {
                    BodySubject::Native(_) => NATIVE_BOOL,
                    BodySubject::Governed(_) => fallback_type,
                };
                SemanticDomain::boolean(type_id, [*value])
            }
            ProgramExpression::Integer { value } => {
                let type_id = match symbol {
                    BodySubject::Native(body) => native_type_id(body.integer_scalar()),
                    BodySubject::Governed(_) => fallback_type,
                };
                parse_integer(value).map_or_else(
                    || self.static_domain(type_id),
                    |value| {
                        SemanticDomain::integer(
                            type_id,
                            [IntegerInterval::new(value, value).expect("equal bounds are valid")],
                            [],
                        )
                    },
                )
            }
            ProgramExpression::Variant { name } => {
                if last_path_segment(name) == "None"
                    && let Some(SemanticType::Option { value }) =
                        self.types.get(fallback_type).map(|value| value.semantic())
                {
                    return SemanticDomain::Option {
                        type_id: fallback_type.into(),
                        none: true,
                        some: Box::new(SemanticDomain::bottom(nested_type_id(value))),
                    };
                }
                SemanticDomain::Enum {
                    type_id: fallback_type.into(),
                    variants: [(last_path_segment(name).into(), None)]
                        .into_iter()
                        .collect(),
                }
            }
            ProgramExpression::Tuple { elements } => {
                let static_elements = self.types.get(fallback_type).and_then(|value| {
                    if let SemanticType::Tuple { elements } = value.semantic() {
                        Some(elements)
                    } else {
                        None
                    }
                });
                SemanticDomain::Tuple {
                    type_id: fallback_type.into(),
                    elements: elements
                        .iter()
                        .enumerate()
                        .map(|(index, element)| {
                            let element_type = static_elements
                                .and_then(|elements| elements.get(index))
                                .map(nested_type_id);
                            self.evaluate_expression(
                                symbol,
                                element,
                                element_type.as_deref(),
                                environment,
                                outputs,
                                state,
                                provenance,
                            )
                        })
                        .collect(),
                }
            }
            ProgramExpression::Field { base, .. } => {
                let _ = self.evaluate_expression(
                    symbol,
                    base,
                    None,
                    environment,
                    outputs,
                    state,
                    provenance,
                );
                self.static_domain(fallback_type)
            }
            ProgramExpression::Construction {
                constructor,
                arguments,
            } => self.evaluate_construction(
                symbol,
                constructor,
                arguments,
                fallback_type,
                environment,
                outputs,
                state,
                provenance,
            ),
            ProgramExpression::PatternTest { .. } => {
                SemanticDomain::boolean(fallback_type, [false, true])
            }
            ProgramExpression::Call {
                reference,
                arguments,
            } => self.evaluate_call(
                symbol,
                reference,
                arguments,
                fallback_type,
                environment,
                outputs,
                state,
                provenance,
            ),
            ProgramExpression::MethodCall {
                receiver,
                method,
                arguments,
            } => self.evaluate_method_call(
                symbol,
                receiver,
                method,
                arguments,
                fallback_type,
                environment,
                outputs,
                state,
                provenance,
            ),
            ProgramExpression::Binary {
                operator,
                left,
                right,
            } => self.evaluate_binary(
                symbol,
                operator,
                left,
                right,
                fallback_type,
                environment,
                outputs,
                state,
                provenance,
            ),
            ProgramExpression::Unary { operator, value } if operator == "!" => {
                let value = self.evaluate_expression(
                    symbol,
                    value,
                    expected_type,
                    environment,
                    outputs,
                    state,
                    provenance,
                );
                if let SemanticDomain::Boolean { type_id, values } = value {
                    SemanticDomain::boolean(type_id, values.into_iter().map(|value| !value))
                } else {
                    self.static_domain(fallback_type)
                }
            }
            ProgramExpression::Try { value } => {
                let value = self.evaluate_expression(
                    symbol,
                    value,
                    None,
                    environment,
                    outputs,
                    state,
                    provenance,
                );
                match value {
                    SemanticDomain::Result { ok, .. } => *ok,
                    _ => self.static_domain(fallback_type),
                }
            }
            ProgramExpression::Reference { value, .. } => {
                let _ = self.evaluate_expression(
                    symbol,
                    value,
                    None,
                    environment,
                    outputs,
                    state,
                    provenance,
                );
                self.static_domain(fallback_type)
            }
            ProgramExpression::Exceptional { operation } => {
                if operation == "rust.macro.unreachable" {
                    let possible = SemanticDomain::Top {
                        type_id: "type:control_reachability".into(),
                    };
                    let required = SemanticDomain::bottom("type:control_reachability");
                    let (coverage, derivation) = if environment.unsupported_pattern_reachability {
                        (
                            AnalysisCoverageState::Unsupported,
                            "unsupported_pattern_reachability",
                        )
                    } else {
                        (
                            AnalysisCoverageState::Partial,
                            "reachable_impossible_state_assertion",
                        )
                    };
                    state.add_check(
                        DomainCheckKind::ImpossibleStateAssertion,
                        symbol.id(),
                        symbol.id(),
                        possible,
                        required,
                        coverage,
                        SemanticProvenance::from_program(
                            provenance,
                            symbol.id(),
                            derivation,
                            vec![symbol.id().into()],
                        ),
                        vec![symbol.id().into(), "unreachable!".into()],
                    );
                } else {
                    state
                        .exceptional
                        .entry(symbol.id().into())
                        .or_default()
                        .push("reachable_panic".into());
                }
                SemanticDomain::bottom(fallback_type)
            }
            ProgramExpression::Unit | ProgramExpression::StructuralEffect { .. } => {
                self.static_domain(fallback_type)
            }
            ProgramExpression::Unsupported { .. } | ProgramExpression::Unary { .. } => {
                SemanticDomain::Top {
                    type_id: fallback_type.into(),
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_construction(
        &self,
        symbol: BodySubject<'_>,
        constructor: &str,
        arguments: &[ProgramExpression],
        expected_type: &str,
        environment: &Environment,
        outputs: &BTreeMap<String, SemanticDomain>,
        state: &mut AnalysisState,
        provenance: &ProgramProvenance,
    ) -> SemanticDomain {
        match last_path_segment(constructor) {
            "Some" => {
                let payload_type = self.types.get(expected_type).and_then(|value| {
                    if let SemanticType::Option { value } = value.semantic() {
                        Some(nested_type_id(value))
                    } else {
                        None
                    }
                });
                let payload = arguments.first().map_or_else(
                    || SemanticDomain::Top {
                        type_id: payload_type
                            .clone()
                            .unwrap_or_else(|| "type:unknown".into()),
                    },
                    |value| {
                        self.evaluate_expression(
                            symbol,
                            value,
                            payload_type.as_deref(),
                            environment,
                            outputs,
                            state,
                            provenance,
                        )
                    },
                );
                SemanticDomain::Option {
                    type_id: expected_type.into(),
                    none: false,
                    some: Box::new(payload),
                }
            }
            "Ok" | "Err" => {
                let types = self.types.get(expected_type).and_then(|value| {
                    if let SemanticType::Result { success, error } = value.semantic() {
                        Some((nested_type_id(success), nested_type_id(error)))
                    } else {
                        None
                    }
                });
                let ok_type = types
                    .as_ref()
                    .map_or("type:unknown", |value| value.0.as_str());
                let err_type = types
                    .as_ref()
                    .map_or("type:unknown", |value| value.1.as_str());
                let payload_type = if last_path_segment(constructor) == "Ok" {
                    ok_type
                } else {
                    err_type
                };
                let payload = arguments.first().map_or_else(
                    || self.static_domain(payload_type),
                    |value| {
                        self.evaluate_expression(
                            symbol,
                            value,
                            Some(payload_type),
                            environment,
                            outputs,
                            state,
                            provenance,
                        )
                    },
                );
                SemanticDomain::Result {
                    type_id: expected_type.into(),
                    ok: Box::new(if last_path_segment(constructor) == "Ok" {
                        payload.clone()
                    } else {
                        SemanticDomain::bottom(ok_type)
                    }),
                    err: Box::new(if last_path_segment(constructor) == "Err" {
                        payload
                    } else {
                        SemanticDomain::bottom(err_type)
                    }),
                }
            }
            variant => SemanticDomain::Enum {
                type_id: expected_type.into(),
                variants: [(variant.into(), None)].into_iter().collect(),
            },
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_call(
        &self,
        caller: BodySubject<'_>,
        reference: &str,
        arguments: &[ProgramExpression],
        expected_type: &str,
        environment: &Environment,
        outputs: &BTreeMap<String, SemanticDomain>,
        state: &mut AnalysisState,
        provenance: &ProgramProvenance,
    ) -> SemanticDomain {
        if matches!(caller, BodySubject::Native(_)) {
            let result = self.evaluate_native_call(
                caller,
                reference,
                arguments,
                environment,
                outputs,
                state,
                provenance,
            );
            if let Some(value) = result {
                return SemanticDomain::boolean(NATIVE_BOOL, [value]);
            }
            state.native_call_unresolved = true;
            return self.static_domain(NATIVE_BOOL);
        }
        let resolved = self.calls_for(caller.id()).iter().copied().find(|call| {
            call.caller() == caller.id()
                && call.state() == CallResolutionState::ResolvedStatic
                && call
                    .evidence()
                    .iter()
                    .any(|evidence| evidence.reference() == reference)
        });
        let Some(callee_id) = resolved.and_then(ProgramCall::callee) else {
            for argument in arguments {
                let _ = self.evaluate_expression(
                    caller,
                    argument,
                    None,
                    environment,
                    outputs,
                    state,
                    provenance,
                );
            }
            return SemanticDomain::Top {
                type_id: expected_type.into(),
            };
        };
        let Some(target_symbol) = self.symbols.get(callee_id) else {
            return self.static_domain(expected_type);
        };
        for (argument, parameter) in arguments.iter().zip(target_symbol.parameters()) {
            let possible = self.evaluate_expression(
                caller,
                argument,
                Some(parameter.parameter_type().type_id()),
                environment,
                outputs,
                state,
                provenance,
            );
            let Some(requirement) = self.contract(target_symbol.id()).and_then(|contract| {
                contract
                    .requires()
                    .iter()
                    .find(|requirement| requirement.parameter() == parameter.name())
            }) else {
                continue;
            };
            let Some(required) = self
                .types
                .get(parameter.parameter_type().type_id())
                .and_then(|type_fact| {
                    function_contract::resolve_domain(requirement.domain(), type_fact).ok()
                })
            else {
                continue;
            };
            state.add_check(
                DomainCheckKind::CallPrecondition,
                caller.id(),
                target_symbol.id(),
                possible,
                required,
                AnalysisCoverageState::Proven,
                SemanticProvenance::from_program(
                    provenance,
                    caller.id(),
                    "argument_to_parameter_precondition",
                    vec![
                        caller.id().into(),
                        target_symbol.id().into(),
                        parameter.name().into(),
                    ],
                ),
                vec![
                    caller.id().into(),
                    format!("argument:{reference}"),
                    format!("{}:{}", target_symbol.id(), parameter.name()),
                ],
            );
        }
        outputs
            .get(target_symbol.id())
            .cloned()
            .unwrap_or_else(|| self.static_domain(target_symbol.return_type().type_id()))
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_native_call(
        &self,
        caller: BodySubject<'_>,
        reference: &str,
        arguments: &[ProgramExpression],
        environment: &Environment,
        outputs: &BTreeMap<String, SemanticDomain>,
        state: &mut AnalysisState,
        provenance: &ProgramProvenance,
    ) -> Option<bool> {
        let table = self.native_call_tables?.get(reference)?;
        if arguments.len() > native_sensitivity::MAX_PARAMETERS
            || table.len() != 1 << arguments.len()
        {
            return None;
        }
        let mut mask = 0;
        for (index, argument) in arguments.iter().enumerate() {
            let domain = self.evaluate_expression(
                caller,
                argument,
                Some(NATIVE_BOOL),
                environment,
                outputs,
                state,
                provenance,
            );
            mask |= usize::from(exact_native_bool(domain)?) << index;
        }
        table.get(mask).copied()
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_method_call(
        &self,
        symbol: BodySubject<'_>,
        receiver: &ProgramExpression,
        method: &str,
        arguments: &[ProgramExpression],
        expected_type: &str,
        environment: &Environment,
        outputs: &BTreeMap<String, SemanticDomain>,
        state: &mut AnalysisState,
        provenance: &ProgramProvenance,
    ) -> SemanticDomain {
        let receiver_domain = self.evaluate_expression(
            symbol,
            receiver,
            None,
            environment,
            outputs,
            state,
            provenance,
        );
        let receiver_coverage = expression_domain_coverage(symbol, receiver);
        for argument in arguments {
            let _ = self.evaluate_expression(
                symbol,
                argument,
                None,
                environment,
                outputs,
                state,
                provenance,
            );
        }
        match method {
            "is_some" => match receiver_domain {
                SemanticDomain::Option { none, some, .. } => SemanticDomain::boolean(
                    expected_type,
                    [(!some.is_bottom()).then_some(true), none.then_some(false)]
                        .into_iter()
                        .flatten(),
                ),
                _ => SemanticDomain::boolean(expected_type, [false, true]),
            },
            "is_none" => match receiver_domain {
                SemanticDomain::Option { none, some, .. } => SemanticDomain::boolean(
                    expected_type,
                    [(none).then_some(true), (!some.is_bottom()).then_some(false)]
                        .into_iter()
                        .flatten(),
                ),
                _ => SemanticDomain::boolean(expected_type, [false, true]),
            },
            "is_ok" => match receiver_domain {
                SemanticDomain::Result { ok, err, .. } => SemanticDomain::boolean(
                    expected_type,
                    [
                        (!ok.is_bottom()).then_some(true),
                        (!err.is_bottom()).then_some(false),
                    ]
                    .into_iter()
                    .flatten(),
                ),
                _ => SemanticDomain::boolean(expected_type, [false, true]),
            },
            "is_err" => match receiver_domain {
                SemanticDomain::Result { ok, err, .. } => SemanticDomain::boolean(
                    expected_type,
                    [
                        (!err.is_bottom()).then_some(true),
                        (!ok.is_bottom()).then_some(false),
                    ]
                    .into_iter()
                    .flatten(),
                ),
                _ => SemanticDomain::boolean(expected_type, [false, true]),
            },
            "unwrap" | "expect" => self.evaluate_unwrap(
                symbol,
                method,
                receiver_domain,
                expected_type,
                receiver_coverage,
                state,
                provenance,
            ),
            _ => self.static_domain(expected_type),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_unwrap(
        &self,
        symbol: BodySubject<'_>,
        method: &str,
        receiver: SemanticDomain,
        expected_type: &str,
        coverage: AnalysisCoverageState,
        state: &mut AnalysisState,
        provenance: &ProgramProvenance,
    ) -> SemanticDomain {
        let (possible, required, output) = match receiver.clone() {
            SemanticDomain::Option { type_id, some, .. } => (
                receiver,
                SemanticDomain::Option {
                    type_id,
                    none: false,
                    some: Box::new(self.static_domain(some.type_id())),
                },
                *some,
            ),
            SemanticDomain::Result {
                type_id, ok, err, ..
            } => (
                receiver,
                SemanticDomain::Result {
                    type_id,
                    ok: Box::new(self.static_domain(ok.type_id())),
                    err: Box::new(SemanticDomain::bottom(err.type_id())),
                },
                *ok,
            ),
            _ => return self.static_domain(expected_type),
        };
        state.add_check(
            DomainCheckKind::PartialOperation,
            symbol.id(),
            format!("rust::{method}"),
            possible,
            required,
            coverage,
            SemanticProvenance::from_program(
                provenance,
                symbol.id(),
                "builtin_partial_operation",
                vec![symbol.id().into(), format!("rust::{method}")],
            ),
            vec![symbol.id().into(), format!("rust::{method}")],
        );
        output
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_binary(
        &self,
        symbol: BodySubject<'_>,
        operator: &str,
        left: &ProgramExpression,
        right: &ProgramExpression,
        expected_type: &str,
        environment: &Environment,
        outputs: &BTreeMap<String, SemanticDomain>,
        state: &mut AnalysisState,
        provenance: &ProgramProvenance,
    ) -> SemanticDomain {
        let left_domain = self.evaluate_expression(
            symbol,
            left,
            expected_type.into(),
            environment,
            outputs,
            state,
            provenance,
        );
        let right_domain = self.evaluate_expression(
            symbol,
            right,
            Some(left_domain.type_id()),
            environment,
            outputs,
            state,
            provenance,
        );
        match operator {
            "==" | "!=" | "<" | "<=" | ">" | ">=" => {
                if matches!(symbol, BodySubject::Native(_)) {
                    return native_comparison(operator, &left_domain, &right_domain);
                }
                SemanticDomain::boolean(expected_type, [false, true])
            }
            "/" | "%" => {
                if let SemanticDomain::Integer {
                    type_id,
                    intervals,
                    excluded,
                } = &right_domain
                {
                    let nonzero = SemanticDomain::integer(
                        type_id,
                        intervals.iter().copied(),
                        excluded.iter().copied().chain([0]),
                    );
                    state.add_check(
                        DomainCheckKind::PartialOperation,
                        symbol.id(),
                        format!("rust::integer_{operator}"),
                        right_domain,
                        nonzero,
                        expression_domain_coverage(symbol, right),
                        SemanticProvenance::from_program(
                            provenance,
                            symbol.id(),
                            "integer_nonzero_denominator",
                            vec![symbol.id().into(), operator.into()],
                        ),
                        vec![symbol.id().into(), format!("denominator:{operator}")],
                    );
                }
                // Checking a denominator does not establish a quotient or remainder.
                SemanticDomain::Top {
                    type_id: expected_type.into(),
                }
            }
            "+" | "-" | "*" => {
                if let BodySubject::Native(body) = symbol {
                    let result = native_integer_arithmetic(
                        body.integer_scalar(),
                        operator,
                        &left_domain,
                        &right_domain,
                    );
                    if let Some(domain) = result {
                        return domain;
                    }
                    state.native_integer_unresolved = true;
                    return self.static_domain(expected_type);
                }
                // Rust overflow can trap or wrap depending on the build.
                // Keep exact arithmetic only inside the observed result type.
                integer_arithmetic(operator, &left_domain, &right_domain)
                    .filter(|result| result.is_subset_of(&self.static_domain(expected_type)))
                    .unwrap_or_else(|| SemanticDomain::Top {
                        type_id: expected_type.into(),
                    })
            }
            _ => self.static_domain(expected_type),
        }
    }

    fn observe_native_guard(
        &self,
        subject: BodySubject<'_>,
        expression: &ProgramExpression,
        provenance: &ProgramProvenance,
        environment: &Environment,
        outputs: &BTreeMap<String, SemanticDomain>,
        state: &mut AnalysisState,
    ) -> Option<bool> {
        let BodySubject::Native(body) = subject else {
            return None;
        };
        let guards = state.native_guard_values.as_mut()?;
        if let ProgramExpression::Boolean { value } = expression {
            return Some(*value);
        }
        if environment.unsupported_pattern_reachability || !supported_native_guard(expression, true)
        {
            return None;
        }
        let value = evaluate_native_guard(self, body, expression, provenance, environment, outputs);
        if !supported_native_guard(expression, false) {
            guards
                .entry(provenance.clone())
                .and_modify(|prior| *prior = None)
                .or_insert(value);
        }
        value
    }

    fn refine_condition(
        condition: &ProgramExpression,
        environment: &Environment,
    ) -> (Environment, Environment) {
        let mut then_environment = environment.clone();
        let mut else_environment = environment.clone();
        match condition {
            ProgramExpression::Binding { name } => {
                refine_boolean_binding(name, true, &mut then_environment);
                refine_boolean_binding(name, false, &mut else_environment);
            }
            ProgramExpression::Unary { operator, value } if operator == "!" => {
                let (false_branch, true_branch) = Self::refine_condition(value, environment);
                return (true_branch, false_branch);
            }
            ProgramExpression::MethodCall {
                receiver,
                method,
                arguments,
            } if arguments.is_empty() => {
                if let Some(binding) = expression_binding(receiver) {
                    refine_wrapper_binding(binding, method, true, &mut then_environment);
                    refine_wrapper_binding(binding, method, false, &mut else_environment);
                }
            }
            ProgramExpression::PatternTest { pattern, value } => {
                if let Some(binding) = expression_binding(value)
                    && let Some(domain) = environment.values.get(binding)
                {
                    let matched = domain_for_pattern(pattern, domain);
                    let remaining = domain
                        .difference(&matched)
                        .unwrap_or_else(|| domain.clone());
                    then_environment.values.insert(binding.into(), matched);
                    else_environment.values.insert(binding.into(), remaining);
                }
            }
            ProgramExpression::Binary {
                operator,
                left,
                right,
            } => refine_comparison(
                operator,
                left,
                right,
                &mut then_environment,
                &mut else_environment,
            ),
            _ => {}
        }
        then_environment.normalize_reachability();
        else_environment.normalize_reachability();
        (then_environment, else_environment)
    }
}

fn expression_domain_coverage(
    symbol: BodySubject<'_>,
    expression: &ProgramExpression,
) -> AnalysisCoverageState {
    match expression {
        ProgramExpression::Binding { name } if symbol.is_parameter(name) => {
            AnalysisCoverageState::Proven
        }
        ProgramExpression::Boolean { .. }
        | ProgramExpression::Integer { .. }
        | ProgramExpression::Unit
        | ProgramExpression::Variant { .. }
        | ProgramExpression::Tuple { .. }
        | ProgramExpression::Construction { .. } => AnalysisCoverageState::Proven,
        ProgramExpression::Call { .. }
        | ProgramExpression::Field { .. }
        | ProgramExpression::MethodCall { .. }
        | ProgramExpression::Binding { .. }
        | ProgramExpression::PatternTest { .. }
        | ProgramExpression::Binary { .. }
        | ProgramExpression::Unary { .. }
        | ProgramExpression::Try { .. }
        | ProgramExpression::Reference { .. }
        | ProgramExpression::Exceptional { .. }
        | ProgramExpression::StructuralEffect { .. }
        | ProgramExpression::Unsupported { .. } => AnalysisCoverageState::Unknown,
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct AnalysisState {
    checks: Vec<DomainCheck>,
    violations: Vec<SemanticViolation>,
    exceptional: BTreeMap<String, Vec<String>>,
    native_call_unresolved: bool,
    native_integer_unresolved: bool,
    native_abrupt_path: bool,
    native_guard_values: Option<BTreeMap<ProgramProvenance, Option<bool>>>,
}

#[derive(Serialize)]
struct ViolationIdentity<'a> {
    kind: DomainCheckKind,
    producer_symbol: &'a str,
    consumer_symbol: &'a str,
    producer_domain: &'a SemanticDomain,
    required_domain: &'a SemanticDomain,
    counter_domain: &'a Option<SemanticDomain>,
    flow: &'a [String],
    provenance: &'a SemanticProvenance,
}

impl AnalysisState {
    // A direct allocation supplies a non-nil domain. Indirect SSA values
    // are unconstrained here and cannot produce either a proof or a finding.
    fn check_command_pointers(&mut self, report: &NativePointerObservations) -> CommandCoverage {
        let mut groups = BTreeSet::new();
        let mut proved = 0;
        let mut unknown = 0;
        for site in &report.operations {
            let id = fact_id(
                "command_operation",
                &(&report.binding, &site.group, site.ordinal),
            );
            let required = SemanticDomain::boolean(NATIVE_BOOL, [true]);
            let (possible, coverage) = match site.origin {
                PointerOrigin::Allocation => (required.clone(), AnalysisCoverageState::Proven),
                PointerOrigin::Nil => (
                    SemanticDomain::boolean(NATIVE_BOOL, [false]),
                    AnalysisCoverageState::Partial,
                ),
                PointerOrigin::Unknown => (
                    SemanticDomain::boolean(NATIVE_BOOL, [false, true]),
                    AnalysisCoverageState::Unknown,
                ),
            };
            self.add_check(
                DomainCheckKind::PartialOperation,
                &id,
                COMMAND_POINTER,
                possible,
                required,
                coverage,
                SemanticProvenance {
                    path: site.path.clone(),
                    line: site.line,
                    column: site.column,
                    symbol: id.clone(),
                    derivation: COMMAND_POINTER.into(),
                    inputs: vec![
                        report.binding.clone(),
                        report.evidence.clone(),
                        site.group.clone(),
                        site.operation.clone(),
                        site.ordinal.to_string(),
                    ],
                },
                vec![id.clone(), COMMAND_POINTER.into()],
            );
            match self.checks.last().map(|c| c.state) {
                Some(AnalysisCoverageState::Proven) => {
                    proved += 1;
                    groups.insert(&site.group);
                }
                Some(AnalysisCoverageState::Unknown) => unknown += 1,
                _ => {}
            }
        }
        CommandCoverage {
            binding: report.binding.clone(),
            groups: report.groups,
            proved_groups: groups.len(),
            proved,
            unknown,
            unlocated: report.unlocated,
            generated: report.generated,
        }
    }

    // A receiver state is defined by a nonempty set of field predicates.
    // A nil pointer cannot satisfy one. State analysis validates the named
    // state and the snapshot evaluator separately gates incoming calls.
    fn check_receiver_dereferences(
        &mut self,
        psm: &ProgramSemanticModel,
        contracts: &ResolvedFunctionContracts,
    ) {
        for access in psm
            .native_graphs()
            .into_iter()
            .flatten()
            .flat_map(|graph| &graph.state_accesses)
            .filter(|access| access.receiver_stores.is_some())
        {
            let id = &access.symbol;
            let site = &access.site;
            let (Ok(line), Ok(column)) = (
                u32::try_from(site.start_line),
                u32::try_from(site.start_byte_column),
            ) else {
                continue;
            };
            let precondition = contracts.get(id).and_then(|c| c.state_requires().first());
            let mut inputs = vec![contracts.digest().to_owned(), access.field.clone()];
            let possible = if let Some(required) = precondition {
                inputs.push(required.state().to_owned());
                SemanticDomain::boolean(NATIVE_BOOL, [true])
            } else {
                SemanticDomain::boolean(NATIVE_BOOL, [false, true])
            };
            self.add_check(
                DomainCheckKind::PartialOperation,
                id,
                "go.receiver_non_nil",
                possible,
                SemanticDomain::boolean(NATIVE_BOOL, [true]),
                AnalysisCoverageState::Partial,
                SemanticProvenance {
                    path: site.path.clone(),
                    line,
                    column,
                    symbol: id.clone(),
                    derivation: NATIVE_RECEIVER_PRESENT.into(),
                    inputs,
                },
                vec![id.clone(), "go.receiver_non_nil".into()],
            );
        }
    }

    // A constant return establishes a postcondition only. It does not supply
    // a complete function summary or admit execution and control-flow events.
    fn check_native_returns(
        &mut self,
        psm: &ProgramSemanticModel,
        contracts: &ResolvedFunctionContracts,
    ) -> BTreeMap<String, String> {
        if contracts.native_returns.is_empty() {
            return BTreeMap::new();
        }
        let start = self.violations.len();
        let symbols = psm
            .native_graphs()
            .into_iter()
            .flatten()
            .flat_map(|graph| &graph.symbols)
            .map(|symbol| (symbol.id.as_str(), symbol))
            .collect::<BTreeMap<_, _>>();
        let transfers = psm
            .native_graphs()
            .into_iter()
            .flatten()
            .flat_map(crate::program_semantics::native_graph::NativeLanguageGraph::effect_calls)
            .filter(|call| call.transfers_boolean())
            .filter_map(|call| {
                Some((
                    call.caller.as_str(),
                    (call.callee.as_deref()?, call.negates_result),
                ))
            })
            .collect::<BTreeMap<_, _>>();
        for symbol in symbols.values() {
            let Some(requirement) = contracts.native_returns.get(&symbol.id) else {
                continue;
            };
            let (chain, result) =
                symbol.boolean_return_chain(&symbols, &transfers, native_calls::MAX_DEPTH);
            let mut flow = chain.iter().map(|s| s.id.clone()).collect::<Vec<_>>();
            let (possible, coverage) = match result {
                Some(value) => (
                    SemanticDomain::boolean(NATIVE_BOOL, [value]),
                    AnalysisCoverageState::Partial,
                ),
                None => (
                    SemanticDomain::boolean(NATIVE_BOOL, [false, true]),
                    AnalysisCoverageState::Unknown,
                ),
            };
            let mut inputs = vec![requirement.path.clone(), contracts.digest().into()];
            inputs.extend(flow.iter().skip(1).cloned());
            flow.push("return".into());
            let site = &symbol.declaration;
            let (Ok(line), Ok(column)) = (
                u32::try_from(site.start_line),
                u32::try_from(site.start_byte_column),
            ) else {
                continue;
            };
            self.add_check(
                DomainCheckKind::FunctionPostcondition,
                &symbol.id,
                &symbol.id,
                possible,
                SemanticDomain::boolean(NATIVE_BOOL, [requirement.required]),
                coverage,
                SemanticProvenance {
                    path: site.path.clone(),
                    line,
                    column,
                    symbol: symbol.id.clone(),
                    derivation: NATIVE_BOOLEAN_RETURN.into(),
                    inputs,
                },
                flow,
            );
        }
        native_return_messages(psm, &symbols, contracts, &self.violations[start..])
    }

    #[allow(clippy::too_many_arguments)]
    fn add_check(
        &mut self,
        kind: DomainCheckKind,
        producer_symbol: impl Into<String>,
        consumer_symbol: impl Into<String>,
        possible_domain: SemanticDomain,
        required_domain: SemanticDomain,
        requested_state: AnalysisCoverageState,
        provenance: SemanticProvenance,
        flow: Vec<String>,
    ) {
        let producer_symbol = producer_symbol.into();
        let consumer_symbol = consumer_symbol.into();
        let state = if possible_domain.is_subset_of(&required_domain) {
            AnalysisCoverageState::Proven
        } else {
            requested_state
        };
        let id = fact_id(
            "domain_check",
            &(
                kind,
                &producer_symbol,
                &consumer_symbol,
                &possible_domain,
                &required_domain,
                &provenance,
            ),
        );
        self.checks.push(DomainCheck {
            id,
            kind,
            producer_symbol: producer_symbol.clone(),
            consumer_symbol: consumer_symbol.clone(),
            possible_domain: possible_domain.clone(),
            required_domain: required_domain.clone(),
            state,
            provenance: provenance.clone(),
        });
        if possible_domain.is_subset_of(&required_domain)
            || matches!(
                requested_state,
                AnalysisCoverageState::Unknown | AnalysisCoverageState::Unsupported
            )
        {
            return;
        }
        let counter_domain = possible_domain.difference(&required_domain);
        let message = format!(
            "possible domain from `{producer_symbol}` is not a subset of the domain required by `{consumer_symbol}`"
        );
        let fingerprint = fact_id(
            "semantic_violation",
            &ViolationIdentity {
                kind,
                producer_symbol: &producer_symbol,
                consumer_symbol: &consumer_symbol,
                producer_domain: &possible_domain,
                required_domain: &required_domain,
                counter_domain: &counter_domain,
                flow: &flow,
                provenance: &provenance,
            },
        );
        self.violations.push(SemanticViolation {
            fingerprint,
            kind,
            producer_symbol,
            consumer_symbol,
            producer_domain: possible_domain,
            required_domain,
            counter_domain,
            flow,
            message,
            provenance,
        });
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Environment {
    values: BTreeMap<String, SemanticDomain>,
    reachable: bool,
    unsupported_pattern_reachability: bool,
}

impl Environment {
    fn unreachable() -> Self {
        Self {
            values: BTreeMap::new(),
            reachable: false,
            unsupported_pattern_reachability: false,
        }
    }

    fn join(&self, other: &Self) -> Self {
        if !self.reachable {
            return other.clone();
        }
        if !other.reachable {
            return self.clone();
        }
        let names = self
            .values
            .keys()
            .chain(other.values.keys())
            .cloned()
            .collect::<BTreeSet<_>>();
        Self {
            values: names
                .into_iter()
                .filter_map(
                    |name| match (self.values.get(&name), other.values.get(&name)) {
                        (Some(left), Some(right)) => Some((name, left.join(right))),
                        (Some(value), None) | (None, Some(value)) => Some((name, value.clone())),
                        (None, None) => None,
                    },
                )
                .collect(),
            reachable: true,
            unsupported_pattern_reachability: self.unsupported_pattern_reachability
                && other.unsupported_pattern_reachability,
        }
    }

    fn widen(&self, other: &Self) -> Self {
        let mut joined = self.join(other);
        for (name, value) in &mut joined.values {
            if let (Some(previous), Some(next)) = (self.values.get(name), other.values.get(name)) {
                *value = previous.widen(next);
            }
        }
        joined
    }

    fn normalize_reachability(&mut self) {
        if self.values.values().any(SemanticDomain::is_bottom) {
            self.reachable = false;
        }
    }
}

fn refine_boolean_binding(name: &str, value: bool, environment: &mut Environment) {
    let Some(current) = environment.values.get(name) else {
        return;
    };
    let required = SemanticDomain::boolean(current.type_id(), [value]);
    environment
        .values
        .insert(name.into(), current.intersection(&required));
}

fn refine_wrapper_binding(name: &str, predicate: &str, truth: bool, environment: &mut Environment) {
    let Some(current) = environment.values.get(name).cloned() else {
        return;
    };
    let refined = match current {
        SemanticDomain::Option {
            type_id,
            none,
            some,
        } => match (predicate, truth) {
            ("is_some", true) | ("is_none", false) => SemanticDomain::Option {
                type_id,
                none: false,
                some,
            },
            ("is_some", false) | ("is_none", true) => SemanticDomain::Option {
                type_id,
                none,
                some: Box::new(SemanticDomain::bottom(some.type_id())),
            },
            _ => return,
        },
        SemanticDomain::Result { type_id, ok, err } => match (predicate, truth) {
            ("is_ok", true) | ("is_err", false) => SemanticDomain::Result {
                type_id,
                ok,
                err: Box::new(SemanticDomain::bottom(err.type_id())),
            },
            ("is_ok", false) | ("is_err", true) => SemanticDomain::Result {
                type_id,
                ok: Box::new(SemanticDomain::bottom(ok.type_id())),
                err,
            },
            _ => return,
        },
        _ => return,
    };
    environment.values.insert(name.into(), refined);
}

fn native_comparison(
    operator: &str,
    left: &SemanticDomain,
    right: &SemanticDomain,
) -> SemanticDomain {
    match (left, right) {
        (
            SemanticDomain::Boolean {
                type_id: left_id,
                values: left_values,
            },
            SemanticDomain::Boolean {
                type_id: right_id,
                values: right_values,
            },
        ) if left_id == NATIVE_BOOL && right_id == left_id && matches!(operator, "==" | "!=") => {
            let equal = operator == "==";
            return SemanticDomain::boolean(
                NATIVE_BOOL,
                left_values.iter().flat_map(|left| {
                    right_values
                        .iter()
                        .map(move |right| (left == right) == equal)
                }),
            );
        }
        (
            SemanticDomain::Integer {
                type_id: left_id,
                intervals: left_values,
                excluded: left_excluded,
            },
            SemanticDomain::Integer {
                type_id: right_id,
                intervals: right_values,
                excluded: right_excluded,
            },
        ) if left_id == right_id
            && matches!(
                left_id.as_str(),
                NATIVE_GO_INT64 | NATIVE_PYTHON_LITERAL | NATIVE_PYTHON_INTEGER
            )
            && left_excluded.is_empty()
            && right_excluded.is_empty()
            && let ([left], [right]) = (left_values.as_slice(), right_values.as_slice())
            && left.lower() == left.upper()
            && right.lower() == right.upper() =>
        {
            let (left, right) = (left.lower(), right.lower());
            let result = match operator {
                "==" => left == right,
                "!=" => left != right,
                "<" => left < right,
                "<=" => left <= right,
                ">" => left > right,
                ">=" => left >= right,
                _ => return SemanticDomain::boolean(NATIVE_BOOL, [false, true]),
            };
            return SemanticDomain::boolean(NATIVE_BOOL, [result]);
        }
        _ => {}
    }
    SemanticDomain::boolean(NATIVE_BOOL, [false, true])
}

fn refine_comparison(
    operator: &str,
    left: &ProgramExpression,
    right: &ProgramExpression,
    then_environment: &mut Environment,
    else_environment: &mut Environment,
) {
    let (Some(binding), ProgramExpression::Integer { value }) = (expression_binding(left), right)
    else {
        return;
    };
    let Some(value) = parse_integer(value) else {
        return;
    };
    let Some(current) = then_environment.values.get(binding).cloned() else {
        return;
    };
    let type_id = current.type_id().to_owned();
    let (then_interval, else_interval, then_excluded, else_excluded) = match operator {
        "==" => (
            (value, value),
            (i128::MIN, i128::MAX),
            Vec::new(),
            vec![value],
        ),
        "!=" => (
            (i128::MIN, i128::MAX),
            (value, value),
            vec![value],
            Vec::new(),
        ),
        "<" => (
            (i128::MIN, value.saturating_sub(1)),
            (value, i128::MAX),
            Vec::new(),
            Vec::new(),
        ),
        "<=" => (
            (i128::MIN, value),
            (value.saturating_add(1), i128::MAX),
            Vec::new(),
            Vec::new(),
        ),
        ">" => (
            (value.saturating_add(1), i128::MAX),
            (i128::MIN, value),
            Vec::new(),
            Vec::new(),
        ),
        ">=" => (
            (value, i128::MAX),
            (i128::MIN, value.saturating_sub(1)),
            Vec::new(),
            Vec::new(),
        ),
        _ => return,
    };
    let then_required = IntegerInterval::new(then_interval.0, then_interval.1).map_or_else(
        || SemanticDomain::bottom(&type_id),
        |interval| SemanticDomain::integer(&type_id, [interval], then_excluded),
    );
    let else_required = IntegerInterval::new(else_interval.0, else_interval.1).map_or_else(
        || SemanticDomain::bottom(&type_id),
        |interval| SemanticDomain::integer(&type_id, [interval], else_excluded),
    );
    then_environment
        .values
        .insert(binding.into(), current.intersection(&then_required));
    else_environment
        .values
        .insert(binding.into(), current.intersection(&else_required));
}

fn bind_pattern(pattern: &ProgramPattern, domain: &SemanticDomain, environment: &mut Environment) {
    match pattern {
        ProgramPattern::Binding { name } => {
            environment.values.insert(name.clone(), domain.clone());
        }
        ProgramPattern::Variant { fields, .. } => {
            let payload = match domain {
                SemanticDomain::Option { some, .. } => Some(some.as_ref()),
                SemanticDomain::Result { ok, err, .. } if !ok.is_bottom() => Some(ok.as_ref()),
                SemanticDomain::Result { err, .. } => Some(err.as_ref()),
                _ => None,
            };
            // A pattern still shadows an outer binding when its payload
            // cannot be resolved (for example a poll of an opaque future).
            for field in fields {
                bind_pattern(
                    field,
                    payload.unwrap_or(&SemanticDomain::Top {
                        type_id: "type:unknown".into(),
                    }),
                    environment,
                );
            }
        }
        ProgramPattern::Tuple { elements } => {
            for (index, pattern) in elements.iter().enumerate() {
                let value = match domain {
                    SemanticDomain::Tuple {
                        elements: values, ..
                    } => values.get(index),
                    _ => None,
                };
                bind_pattern(
                    pattern,
                    value.unwrap_or(&SemanticDomain::Top {
                        type_id: "type:unknown".into(),
                    }),
                    environment,
                );
            }
        }
        ProgramPattern::Wildcard | ProgramPattern::Unsupported { .. } => {}
    }
}

fn contains_unsupported_pattern(pattern: &ProgramPattern) -> bool {
    match pattern {
        ProgramPattern::Unsupported { .. } => true,
        ProgramPattern::Variant { fields, .. } => fields.iter().any(contains_unsupported_pattern),
        ProgramPattern::Tuple { elements } => elements.iter().any(contains_unsupported_pattern),
        ProgramPattern::Wildcard | ProgramPattern::Binding { .. } => false,
    }
}

fn domain_for_pattern(pattern: &ProgramPattern, source: &SemanticDomain) -> SemanticDomain {
    match pattern {
        ProgramPattern::Wildcard
        | ProgramPattern::Binding { .. }
        | ProgramPattern::Unsupported { .. } => source.clone(),
        ProgramPattern::Variant { name, .. } => match source {
            SemanticDomain::Option {
                type_id,
                none,
                some,
            } => match last_path_segment(name) {
                "None" => SemanticDomain::Option {
                    type_id: type_id.clone(),
                    none: *none,
                    some: Box::new(SemanticDomain::bottom(some.type_id())),
                },
                "Some" => SemanticDomain::Option {
                    type_id: type_id.clone(),
                    none: false,
                    some: some.clone(),
                },
                _ => SemanticDomain::bottom(type_id),
            },
            SemanticDomain::Result { type_id, ok, err } => match last_path_segment(name) {
                "Ok" => SemanticDomain::Result {
                    type_id: type_id.clone(),
                    ok: ok.clone(),
                    err: Box::new(SemanticDomain::bottom(err.type_id())),
                },
                "Err" => SemanticDomain::Result {
                    type_id: type_id.clone(),
                    ok: Box::new(SemanticDomain::bottom(ok.type_id())),
                    err: err.clone(),
                },
                _ => SemanticDomain::bottom(type_id),
            },
            SemanticDomain::Enum { type_id, variants } => {
                let variant = last_path_segment(name);
                SemanticDomain::Enum {
                    type_id: type_id.clone(),
                    variants: variants
                        .get(variant)
                        .map(|payload| [(variant.into(), payload.clone())].into_iter().collect())
                        .unwrap_or_default(),
                }
            }
            SemanticDomain::Top { type_id } | SemanticDomain::Opaque { type_id, top: true } => {
                SemanticDomain::Enum {
                    type_id: type_id.clone(),
                    variants: [(last_path_segment(name).into(), None)]
                        .into_iter()
                        .collect(),
                }
            }
            _ => SemanticDomain::bottom(source.type_id()),
        },
        ProgramPattern::Tuple { elements } => match source {
            SemanticDomain::Tuple {
                type_id,
                elements: values,
            } if elements.len() == values.len() => SemanticDomain::Tuple {
                type_id: type_id.clone(),
                elements: elements
                    .iter()
                    .zip(values)
                    .map(|(pattern, value)| domain_for_pattern(pattern, value))
                    .collect(),
            },
            _ => SemanticDomain::bottom(source.type_id()),
        },
    }
}

fn native_integer_arithmetic(
    scalar: NativeScalar,
    operator: &str,
    left: &SemanticDomain,
    right: &SemanticDomain,
) -> Option<SemanticDomain> {
    let (
        SemanticDomain::Integer {
            type_id,
            intervals: left,
            ..
        },
        SemanticDomain::Integer {
            type_id: right_type,
            intervals: right,
            ..
        },
    ) = (left, right)
    else {
        return None;
    };
    if type_id != right_type
        || type_id != native_type_id(scalar)
        || !matches!(
            scalar,
            NativeScalar::SignedI64 | NativeScalar::PythonBoundedInteger
        )
    {
        return None;
    }
    if left.len().saturating_mul(right.len()) > 64 {
        // A full int64 range bounds wrapping operations. A full i128 range
        // cannot bound an arbitrary Python integer result.
        return (scalar == NativeScalar::SignedI64).then(|| native_scalar_domain(scalar));
    }
    let mut intervals = Vec::new();
    for &a in left {
        for &b in right {
            let (low, high) = checked_integer_bounds(operator, a, b)?;
            if scalar == NativeScalar::SignedI64 {
                if operator == "*"
                    && low != high
                    && (i64::try_from(low).is_err() || i64::try_from(high).is_err())
                {
                    return Some(native_scalar_domain(scalar));
                }
                if !append_wrapping_i64(&mut intervals, low, high)? {
                    return Some(native_scalar_domain(scalar));
                }
            } else {
                intervals.push(IntegerInterval::new(low, high)?);
            }
        }
    }
    Some(SemanticDomain::integer(type_id, intervals, []))
}

fn checked_integer_bounds(
    operator: &str,
    a: IntegerInterval,
    b: IntegerInterval,
) -> Option<(i128, i128)> {
    match operator {
        "+" => Some((
            a.lower().checked_add(b.lower())?,
            a.upper().checked_add(b.upper())?,
        )),
        "-" => Some((
            a.lower().checked_sub(b.upper())?,
            a.upper().checked_sub(b.lower())?,
        )),
        "*" => {
            let endpoints = [
                a.lower().checked_mul(b.lower())?,
                a.lower().checked_mul(b.upper())?,
                a.upper().checked_mul(b.lower())?,
                a.upper().checked_mul(b.upper())?,
            ];
            Some((*endpoints.iter().min()?, *endpoints.iter().max()?))
        }
        _ => None,
    }
}

fn append_wrapping_i64(output: &mut Vec<IntegerInterval>, low: i128, high: i128) -> Option<bool> {
    const WIDTH: i128 = 1 << 64;
    let minimum = i128::from(i64::MIN);
    let maximum = i128::from(i64::MAX);
    if high.checked_sub(low)? >= WIDTH - 1 {
        return Some(false);
    }
    let normalize = |value: i128| Some(value.checked_sub(minimum)?.rem_euclid(WIDTH) + minimum);
    let low = normalize(low)?;
    let high = normalize(high)?;
    if low <= high {
        output.push(IntegerInterval::new(low, high)?);
    } else {
        output.push(IntegerInterval::new(minimum, high)?);
        output.push(IntegerInterval::new(low, maximum)?);
    }
    Some(true)
}

fn integer_arithmetic(
    operator: &str,
    left: &SemanticDomain,
    right: &SemanticDomain,
) -> Option<SemanticDomain> {
    let (
        SemanticDomain::Integer {
            type_id,
            intervals: left,
            ..
        },
        SemanticDomain::Integer {
            intervals: right, ..
        },
    ) = (left, right)
    else {
        return None;
    };
    let mut intervals = Vec::new();
    for left in left {
        for right in right {
            let (min, max) = checked_integer_bounds(operator, *left, *right)?;
            intervals.push(IntegerInterval::new(min, max)?);
        }
    }
    Some(SemanticDomain::integer(type_id, intervals, []))
}

const NATIVE_BOOLEAN_RETURN: &str = "native_boolean_return";
const NATIVE_RECEIVER_PRESENT: &str = "native_receiver_non_nil";
const COMMAND_POINTER: &str = "go.command_pointer_non_nil";
const COMMAND_DOMAIN_VERSION: &str = "2.2.0";
const RECEIVER_DOMAIN_VERSION: &str = "2.1.1";

fn aggregate_coverage(
    summaries: &[FunctionSemanticSummary],
    function_contracts: usize,
    fixed_point_iterations: usize,
    recursive_components: usize,
    interprocedural_transfers: usize,
    state: &AnalysisState,
) -> SemanticAnalysisCoverage {
    let properties = summaries.iter().flat_map(|summary| {
        [
            summary.coverage.precondition_compatibility,
            summary.coverage.postcondition,
            summary.coverage.partial_operations,
            summary.coverage.heap_alias_effects,
            summary.coverage.concurrency,
        ]
    });
    let mut proven = 0;
    let mut partial = 0;
    let mut unknown = 0;
    let mut unsupported = 0;
    let pointers = state
        .checks
        .iter()
        .filter(|check| check.provenance.derivation == COMMAND_POINTER)
        .map(|check| check.state);
    for property in properties.chain(pointers) {
        match property {
            AnalysisCoverageState::Proven => proven += 1,
            AnalysisCoverageState::Partial => partial += 1,
            AnalysisCoverageState::Unknown => unknown += 1,
            AnalysisCoverageState::Unsupported => unsupported += 1,
        }
    }
    SemanticAnalysisCoverage {
        functions_analyzed: summaries.len()
            + state
                .checks
                .iter()
                .filter(|check| {
                    matches!(
                        check.provenance.derivation.as_str(),
                        NATIVE_BOOLEAN_RETURN | NATIVE_RECEIVER_PRESENT
                    )
                })
                .map(|check| check.producer_symbol.as_str())
                .collect::<BTreeSet<_>>()
                .len(),
        function_contracts,
        function_summaries: summaries.len(),
        interprocedural_transfers,
        fixed_point_iterations,
        recursive_components,
        precondition_checks: state
            .checks
            .iter()
            .filter(|check| check.kind == DomainCheckKind::CallPrecondition)
            .count(),
        postcondition_proofs: state
            .checks
            .iter()
            .filter(|check| {
                check.kind == DomainCheckKind::FunctionPostcondition
                    && check.state == AnalysisCoverageState::Proven
            })
            .count(),
        partial_operation_checks: state
            .checks
            .iter()
            .filter(|check| {
                matches!(
                    check.kind,
                    DomainCheckKind::PartialOperation | DomainCheckKind::ImpossibleStateAssertion
                )
            })
            .count(),
        proven_properties: proven,
        partial_properties: partial,
        unknown_properties: unknown,
        unsupported_properties: unsupported,
        violations: state.violations.len(),
    }
}

fn coverage_for_checks<'a>(
    checks: impl Iterator<Item = &'a DomainCheck>,
    has_violation: bool,
    has_unsupported: bool,
) -> AnalysisCoverageState {
    let (count, unsupported) = checks.fold((0, 0), |(count, unsupported), check| {
        (
            count + 1,
            unsupported + usize::from(check.state == AnalysisCoverageState::Unsupported),
        )
    });
    if has_violation {
        AnalysisCoverageState::Partial
    } else if count > 0 && count == unsupported {
        AnalysisCoverageState::Unsupported
    } else if count > 0 && !has_unsupported && unsupported == 0 {
        AnalysisCoverageState::Proven
    } else if count > 0 {
        AnalysisCoverageState::Partial
    } else if has_unsupported {
        AnalysisCoverageState::Unsupported
    } else {
        AnalysisCoverageState::Unknown
    }
}

// Project only unambiguous static context. A transformed result (for example,
// a tuple projection) is not an unchanged return or a runtime call trace.
fn native_return_messages(
    psm: &ProgramSemanticModel,
    symbols: &BTreeMap<&str, &crate::program_semantics::native_graph::NativeGraphSymbol>,
    contracts: &ResolvedFunctionContracts,
    violations: &[SemanticViolation],
) -> BTreeMap<String, String> {
    use std::fmt::Write as _;
    let mut messages = BTreeMap::new();
    if violations.is_empty() {
        return messages;
    }
    let graphs = psm.native_graphs().into_iter().flatten();
    let mut calls = BTreeMap::new();
    for call in
        graphs.flat_map(crate::program_semantics::native_graph::NativeLanguageGraph::effect_calls)
    {
        calls
            .entry(call.caller.as_str())
            .and_modify(|slot| *slot = None)
            .or_insert(Some(call));
    }
    for failure in violations {
        let SemanticDomain::Boolean { values, .. } = &failure.producer_domain else {
            continue;
        };
        let [actual] = values.as_slice() else {
            continue;
        };
        let id = &failure.producer_symbol;
        let (Some(binding), Some(&symbol)) =
            (contracts.native_returns.get(id), symbols.get(id.as_str()))
        else {
            continue;
        };
        let mut message = format!(
            "`{}.{}` returns `{}` on normal exit. The contract in `{}` requires `{}`.",
            symbol.package, symbol.name, actual, binding.path, binding.required
        );
        let mut current = symbol;
        let mut seen = BTreeSet::from([symbol.id.as_str()]);
        for _ in 0..native_calls::MAX_DEPTH {
            let Some(Some(call)) = calls.get(current.id.as_str()) else {
                break;
            };
            let Some(&target) = call.callee.as_deref().and_then(|key| symbols.get(key)) else {
                break;
            };
            if call.activation != "ORDINARY" || !seen.insert(target.id.as_str()) {
                break;
            }
            let relation = if call.negates_result {
                "Negates the result of"
            } else if call.forwards_result {
                "Forwards the result of"
            } else {
                "Static call to"
            };
            write!(
                message,
                " {relation} `{}.{}` at `{}:{}:{}`.",
                target.package,
                target.name,
                call.site.path,
                call.site.start_line,
                call.site.start_byte_column
            )
            .expect("writing to a string");
            current = target;
        }
        messages.insert(id.clone(), message);
    }
    messages
}

fn finding_from_violation(
    violation: &SemanticViolation,
    standard_edition: &str,
    contracts: &ResolvedFunctionContracts,
    explanation: Option<String>,
) -> Result<CanonicalFinding, FindingError> {
    let definition = RuleFindingDefinition::new(
        PROGRAM_DOMAIN_RULE_ID,
        3,
        FindingCategory::Source,
        "Narrow the producer domain through supported control flow, strengthen the caller contract, make the consumer total, or correct an invalid Function Contract.",
    )?;
    let location = FindingLocation::at_path(&violation.provenance.path)?
        .with_span(SourceSpan::new(
            violation.provenance.line,
            violation.provenance.column,
            violation.provenance.line,
            violation.provenance.column,
        )?)
        .with_symbol(&violation.producer_symbol)?;
    let native = contracts.native_returns.get(&violation.producer_symbol);
    let receiver = (violation.provenance.derivation == NATIVE_RECEIVER_PRESENT)
        .then(|| contracts.get(&violation.producer_symbol))
        .flatten()
        .and_then(|c| c.native_subject.as_ref());
    let occurrence = FindingOccurrence::new(
        native
            .map(|binding| vec![binding.owner.clone()])
            .or_else(|| receiver.map(|(owner, _)| vec![owner.clone()]))
            .unwrap_or_default(),
        location,
        explanation.unwrap_or_else(|| {
            format!(
                "{}; abstract counter-domain: {}",
                violation.message,
                violation.counter_domain.as_ref().map_or_else(
                    || "not representable by Semantic Value Domains v1".into(),
                    |domain| serde_json::to_string(domain)
                        .unwrap_or_else(|_| "unserializable counter-domain".into())
                )
            )
        }),
    )?;
    let occurrence = if let Some(binding) = native {
        occurrence.with_discriminator(fact_id(
            "BOOLEAN_RETURN:v1",
            &(&binding.slot, binding.required),
        ))?
    } else if let Some((_, subject)) = receiver {
        occurrence.with_discriminator(fact_id("RECEIVER_NON_NIL:v1", subject))?
    } else {
        occurrence
    };
    CanonicalFinding::failure(
        definition,
        occurrence,
        EvaluatorProvenance::new(
            SEMANTIC_ANALYZER_ID,
            if violation.provenance.derivation == COMMAND_POINTER {
                COMMAND_DOMAIN_VERSION
            } else if violation.provenance.derivation == NATIVE_RECEIVER_PRESENT {
                RECEIVER_DOMAIN_VERSION
            } else {
                SEMANTIC_ANALYSIS_VERSION
            },
        )?,
        standard_edition,
    )
}

fn symbol_provenance(
    symbol: &ExecutableSymbol,
    derivation: &str,
    mut inputs: Vec<String>,
) -> SemanticProvenance {
    inputs.sort();
    inputs.dedup();
    SemanticProvenance {
        path: symbol.source_path().into(),
        line: 1,
        column: 1,
        symbol: symbol.id().into(),
        derivation: derivation.into(),
        inputs,
    }
}

fn fact_id(prefix: &str, value: &impl Serialize) -> String {
    let bytes = serde_json::to_vec(value).expect("semantic identity material is serializable");
    format!("{prefix}:sha256:{:x}", Sha256::digest(bytes))
}

fn expression_binding(expression: &ProgramExpression) -> Option<&str> {
    match expression {
        ProgramExpression::Binding { name } => Some(name),
        _ => None,
    }
}

fn pattern_binding(pattern: &ProgramPattern) -> Option<&str> {
    match pattern {
        ProgramPattern::Binding { name } => Some(name),
        _ => None,
    }
}

fn is_simple_binding(value: &str) -> bool {
    !value.is_empty()
        && value
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '_')
}

fn last_path_segment(value: &str) -> &str {
    value.rsplit("::").next().unwrap_or(value).trim()
}

fn parse_integer(value: &str) -> Option<i128> {
    let digits = value
        .trim()
        .trim_end_matches(|character: char| character.is_ascii_alphabetic())
        .replace('_', "");
    digits.parse().ok()
}

fn nested_type_id(semantic: &SemanticType) -> String {
    let bytes = serde_json::to_vec(semantic).expect("semantic type identity is serializable");
    format!("type:sha256:{:x}", Sha256::digest(bytes))
}

/// Explains why semantic analysis could not construct a canonical result.
#[derive(Debug)]
pub enum SemanticAnalysisError {
    /// Canonical serialization failed.
    Serialization(serde_json::Error),
    /// A normalized finding could not be constructed.
    Finding(FindingError),
}

impl Display for SemanticAnalysisError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Serialization(error) => {
                write!(formatter, "semantic serialization failed: {error}")
            }
            Self::Finding(error) => write!(formatter, "semantic finding failed: {error}"),
        }
    }
}

impl Error for SemanticAnalysisError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Serialization(error) => Some(error),
            Self::Finding(error) => Some(error),
        }
    }
}

impl From<FindingError> for SemanticAnalysisError {
    fn from(value: FindingError) -> Self {
        Self::Finding(value)
    }
}
