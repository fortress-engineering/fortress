//! Original-authority comparison of an admitted native return.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::affected_analysis::sha256;
use crate::contract_coherency::DistributedContractOwnership;
use crate::implementation_observation::SourceOwnership;
use crate::native_observation::NativeSource;
use crate::program_semantics::native_callable::{
    ComposedProgramSemanticModel, LinkedNativeCallable, NativeCallableOutcome,
    SelectedNativeProgram,
};
use crate::semantic_analysis::{
    NativeBooleanCallEvaluation, NativeBooleanReturn, NativeReturnContracts,
    compare_native_boolean_return,
};

/// The exact callable observation and a separately selected authored comparison.
#[derive(Debug)]
pub struct AuthoredNativeReturnObservation {
    /// The complete original physical source view identity.
    pub source_view_ref: String,
    /// The original observed source manifest identity.
    pub source_manifest_digest: String,
    /// Independently bound original governing authority.
    pub authority_binding_digest: String,
    /// Typed native scope, precise body linkage or explicit limitation.
    pub subject: NativeCallableOutcome,
    /// The separately bound authored observation.
    pub comparison: AuthoredNativeReturnComparison,
}

/// Discovery status for the original governed return documents.
#[derive(Debug, Serialize)]
#[serde(tag = "status", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum NativeReturnRequirementCoverage {
    /// Every discovered original requirement is retained, including unselected ones.
    Available {
        /// Exact original slots in canonical order.
        requirements: Vec<NativeReturnRequirementCoverageRow>,
    },
    /// The original inventory could not be established.
    Unavailable {
        /// Bounded failure category.
        reason: NativeReturnComparisonLimitation,
    },
}

/// One original authored native slot and all discovered declarations for it.
#[derive(Debug, Serialize)]
pub struct NativeReturnRequirementCoverageRow {
    subject: String,
    disposition: ReturnRequirementDisposition,
    original_declarations: Vec<OriginalReturnRequirement>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum ReturnRequirementDisposition {
    AmbiguousRequirement,
    NotSelected,
    ComparisonRetained,
    ComparisonUnavailable,
}

#[derive(Debug, Serialize)]
struct OriginalReturnRequirement {
    author: String,
    contract_path: String,
    contract_ref: String,
    required_return: bool,
}

/// Original authored return comparisons across one bounded native program selection.
#[derive(Debug)]
pub struct SelectedNativeReturnAssessment<'a> {
    program: SelectedNativeProgram<'a>,
    comparisons: Vec<(&'a LinkedNativeCallable, AuthoredNativeReturnComparison)>,
    requirement_coverage: Option<NativeReturnRequirementCoverage>,
}

impl<'a> SelectedNativeReturnAssessment<'a> {
    /// Returns the exact source, authority and admitted callable bodies.
    #[must_use]
    pub const fn program(&self) -> &SelectedNativeProgram<'a> {
        &self.program
    }

    /// Returns the full original requirement inventory when explicitly requested.
    #[must_use]
    pub const fn requirement_coverage(&self) -> Option<&NativeReturnRequirementCoverage> {
        self.requirement_coverage.as_ref()
    }

    /// Iterates the comparisons paired with their admitted subjects in slot order.
    #[must_use]
    pub fn comparisons(
        &self,
    ) -> impl ExactSizeIterator<Item = (&'a LinkedNativeCallable, &AuthoredNativeReturnComparison)>
    {
        self.comparisons
            .iter()
            .map(|(link, comparison)| (*link, comparison))
    }
}

pub(crate) fn assess_selected_returns<'a>(
    source: &NativeSource<'_>,
    owners: &[DistributedContractOwnership],
    program: SelectedNativeProgram<'a>,
    include_requirement_coverage: bool,
) -> SelectedNativeReturnAssessment<'a> {
    let contracts = CapturedReturnContracts::read(source, owners);
    let comparisons = program
        .callables()
        .map(|link| {
            let comparison = check_owner(source, link)
                .and_then(|owner| contracts.compare(link, owner, ReturnEvidence::IsolatedBody));
            (link, comparison_outcome(comparison))
        })
        .collect::<Vec<_>>();
    let requirement_coverage = include_requirement_coverage.then(|| {
        if source.binding.native_return_authority_available {
            contracts.requirement_coverage(&comparisons)
        } else {
            NativeReturnRequirementCoverage::Unavailable {
                reason: NativeReturnComparisonLimitation::UnsupportedContractScope,
            }
        }
    });
    SelectedNativeReturnAssessment {
        program,
        comparisons,
        requirement_coverage,
    }
}

/// An exact source callable and its admitted finite call-closure result.
#[derive(Debug)]
pub struct NativeCallObservation {
    subject: NativeCallableOutcome,
    evaluated: Option<NativeBooleanCallEvaluation>,
}

impl NativeCallObservation {
    pub(crate) const fn new(
        subject: NativeCallableOutcome,
        evaluated: Option<NativeBooleanCallEvaluation>,
    ) -> Self {
        Self { subject, evaluated }
    }

    /// Returns the original admitted callable or the explicit source limitation.
    #[must_use]
    pub const fn subject(&self) -> &NativeCallableOutcome {
        &self.subject
    }

    /// Returns the retained finite call interpretation when available.
    #[must_use]
    pub fn evaluation(&self) -> Option<&impl serde::Serialize> {
        self.evaluated.as_ref()
    }

    /// Returns a constant only for a complete zero-argument finite closure.
    #[must_use]
    pub fn constant_return(&self) -> Option<bool> {
        self.evaluated
            .as_ref()
            .and_then(NativeBooleanCallEvaluation::constant_return)
    }

    pub(crate) fn established_root(&self) -> Option<&LinkedNativeCallable> {
        let NativeCallableOutcome::Linked(link) = &self.subject else {
            return None;
        };
        self.evaluated
            .as_ref()
            .filter(|evaluation| evaluation.occurrence() == link.body().binding())?;
        Some(link)
    }
}

/// A composed program and its finite closure results over one original source.
#[derive(Debug)]
pub struct ComposedNativeCallAnalysis<'a> {
    program: ComposedProgramSemanticModel<'a>,
    calls: std::collections::BTreeMap<&'a str, &'a NativeCallObservation>,
}

impl<'a> ComposedNativeCallAnalysis<'a> {
    pub(crate) const fn new(
        program: ComposedProgramSemanticModel<'a>,
        calls: std::collections::BTreeMap<&'a str, &'a NativeCallObservation>,
    ) -> Self {
        Self { program, calls }
    }

    /// Returns the exact selected original program and unchanged Rust component.
    #[must_use]
    pub const fn program(&self) -> &ComposedProgramSemanticModel<'a> {
        &self.program
    }

    /// Returns the closure record for an exact selected declaration slot.
    #[must_use]
    pub fn observation(&self, slot: &str) -> Option<&'a NativeCallObservation> {
        self.calls.get(slot).copied()
    }
}

/// Original authored comparison and the separately retained finite call evaluation.
#[derive(Debug)]
pub struct AuthoredNativeCallReturnObservation {
    /// Selected subject, authored requirement, and original source binding.
    pub observation: AuthoredNativeReturnObservation,
    call_evaluation: Option<NativeBooleanCallEvaluation>,
}

impl AuthoredNativeCallReturnObservation {
    /// Exact call evaluation with dependency occurrences or explicit unavailability.
    #[must_use]
    pub fn call_evaluation(&self) -> Option<&impl serde::Serialize> {
        self.call_evaluation.as_ref()
    }
}

/// Result of resolving an authored requirement in original Module territory.
#[derive(Debug)]
pub enum AuthoredNativeReturnComparison {
    /// The exact original requirement was selected and its Boolean bound compared.
    Observed(BoundNativeReturnComparison),
    /// The known inputs cannot establish the requested authored comparison.
    Unavailable(NativeReturnComparisonLimitation),
}

/// Exact authored evidence alongside the bounded native result comparison.
#[derive(Debug)]
pub struct BoundNativeReturnComparison {
    /// Original Module that owns both the requirement and admitted declaration.
    pub author: String,
    /// Exact path of the original authored document.
    pub contract_path: String,
    /// SHA-256 of the exact authored document.
    pub contract_ref: String,
    /// The required Boolean result from the original authored document.
    pub required_return: bool,
    /// Relation of the observed static bound to the original requirement.
    pub observed_return: NativeBooleanReturn,
}

/// Why the original inputs cannot establish a comparison.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum NativeReturnComparisonLimitation {
    /// The actual observations did not establish a unique callable body.
    SubjectUnavailable,
    /// An independently declared logical source owner is required.
    OwnerUnavailable,
    /// The artifact population or its selected territory is outside supported scope.
    UnsupportedContractScope,
    /// At least one captured authored document is malformed, empty or noncanonical.
    InvalidContractDocument,
    /// No original document contains this exact slot reference.
    RequirementUnavailable,
    /// A purported requirement belongs to another Module.
    ForeignContractOwner,
    /// More than one supported original artifact supplies the slot.
    AmbiguousRequirement,
}

pub(crate) fn compare_captured_native_return(
    source: &NativeSource<'_>,
    subject: NativeCallableOutcome,
) -> AuthoredNativeReturnObservation {
    compare_captured(source, subject, ReturnEvidence::IsolatedBody)
}

pub(crate) fn compare_captured_native_call_return(
    source: &NativeSource<'_>,
    subject: NativeCallableOutcome,
    call_evaluation: Option<NativeBooleanCallEvaluation>,
) -> AuthoredNativeCallReturnObservation {
    let observation = compare_captured(
        source,
        subject,
        ReturnEvidence::ComposedCalls(call_evaluation.as_ref()),
    );
    AuthoredNativeCallReturnObservation {
        observation,
        call_evaluation,
    }
}

#[derive(Clone, Copy)]
enum ReturnEvidence<'a> {
    IsolatedBody,
    ComposedCalls(Option<&'a NativeBooleanCallEvaluation>),
}

fn compare_captured(
    source: &NativeSource<'_>,
    subject: NativeCallableOutcome,
    evidence: ReturnEvidence<'_>,
) -> AuthoredNativeReturnObservation {
    let comparison = match &subject {
        NativeCallableOutcome::Linked(link) => {
            comparison_outcome(check_owner(source, link).and_then(|owner| {
                let contracts = source
                    .binding
                    .native_return_contracts
                    .as_deref()
                    .unwrap_or_default();
                CapturedReturnContracts::read(source, contracts).compare(link, owner, evidence)
            }))
        }
        NativeCallableOutcome::Unavailable(_) => AuthoredNativeReturnComparison::Unavailable(
            NativeReturnComparisonLimitation::SubjectUnavailable,
        ),
    };
    AuthoredNativeReturnObservation {
        source_view_ref: source.view.digest().into(),
        source_manifest_digest: source.binding.source_manifest_digest.clone(),
        authority_binding_digest: source.binding.authority_digest.clone(),
        subject,
        comparison,
    }
}

fn comparison_outcome(
    result: Result<BoundNativeReturnComparison, NativeReturnComparisonLimitation>,
) -> AuthoredNativeReturnComparison {
    result.map_or_else(
        AuthoredNativeReturnComparison::Unavailable,
        AuthoredNativeReturnComparison::Observed,
    )
}

fn check_owner<'a>(
    source: &NativeSource<'_>,
    link: &'a LinkedNativeCallable,
) -> Result<&'a SourceOwnership, NativeReturnComparisonLimitation> {
    use NativeReturnComparisonLimitation as Limit;

    if !source.matches_callable(link) {
        return Err(Limit::SubjectUnavailable);
    }
    link.declared_source_owner().ok_or(Limit::OwnerUnavailable)
}

struct CapturedReturnContract<'a> {
    owner: &'a DistributedContractOwnership,
    bytes: &'a [u8],
    document: NativeReturnContracts,
}

impl<'a> CapturedReturnContract<'a> {
    fn read(
        source: &'a NativeSource<'_>,
        owner: &'a DistributedContractOwnership,
    ) -> Result<Self, NativeReturnComparisonLimitation> {
        use NativeReturnComparisonLimitation as Limit;

        let path = owner.path();
        if !path.ends_with("/data/native_function_contracts.json") {
            return Err(Limit::UnsupportedContractScope);
        }
        let bytes = source
            .view
            .bytes(path)
            .ok_or(Limit::InvalidContractDocument)?;
        let document = NativeReturnContracts::from_canonical_bytes(bytes)
            .map_err(|_| Limit::InvalidContractDocument)?;
        Ok(Self {
            owner,
            bytes,
            document,
        })
    }
}

struct CapturedReturnContracts<'a> {
    documents: Vec<CapturedReturnContract<'a>>,
    failure: Option<NativeReturnComparisonLimitation>,
}

impl<'a> CapturedReturnContracts<'a> {
    fn read(source: &'a NativeSource<'_>, owners: &'a [DistributedContractOwnership]) -> Self {
        let mut documents = Vec::new();
        let failure = if owners.len() > 64 {
            Some(NativeReturnComparisonLimitation::UnsupportedContractScope)
        } else {
            owners
                .iter()
                .find_map(|owner| match CapturedReturnContract::read(source, owner) {
                    Ok(document) => {
                        documents.push(document);
                        None
                    }
                    Err(failure) => Some(failure),
                })
        };
        Self { documents, failure }
    }

    fn requirement_coverage(
        &self,
        comparisons: &[(&LinkedNativeCallable, AuthoredNativeReturnComparison)],
    ) -> NativeReturnRequirementCoverage {
        if let Some(reason) = self.failure {
            return NativeReturnRequirementCoverage::Unavailable { reason };
        }
        let comparisons: BTreeMap<_, _> = comparisons
            .iter()
            .map(|(link, comparison)| (link.slot_ref(), comparison))
            .collect();
        let mut requirements = BTreeMap::<_, Vec<_>>::new();
        for document in &self.documents {
            let contract_ref = sha256(document.bytes);
            for (subject, required_return) in document.document.requirements() {
                requirements
                    .entry(subject)
                    .or_default()
                    .push(OriginalReturnRequirement {
                        author: document.owner.module().into(),
                        contract_path: document.owner.path().into(),
                        contract_ref: contract_ref.clone(),
                        required_return,
                    });
            }
        }
        let requirements = requirements
            .into_iter()
            .map(|(subject, mut original_declarations)| {
                use ReturnRequirementDisposition as Disposition;

                original_declarations
                    .sort_by(|left, right| left.contract_path.cmp(&right.contract_path));
                let disposition = if original_declarations.len() > 1 {
                    Disposition::AmbiguousRequirement
                } else {
                    match comparisons.get(subject) {
                        Some(AuthoredNativeReturnComparison::Observed(_)) => {
                            Disposition::ComparisonRetained
                        }
                        Some(AuthoredNativeReturnComparison::Unavailable(_)) => {
                            Disposition::ComparisonUnavailable
                        }
                        None => Disposition::NotSelected,
                    }
                };
                NativeReturnRequirementCoverageRow {
                    subject: subject.into(),
                    disposition,
                    original_declarations,
                }
            })
            .collect();
        NativeReturnRequirementCoverage::Available { requirements }
    }

    fn compare(
        &self,
        link: &LinkedNativeCallable,
        owner: &SourceOwnership,
        evidence: ReturnEvidence<'_>,
    ) -> Result<BoundNativeReturnComparison, NativeReturnComparisonLimitation> {
        use NativeReturnComparisonLimitation as Limit;

        let mut matches = self.documents.iter().filter_map(|document| {
            document
                .document
                .required_return(link.slot_ref())
                .map(|expected| (document, expected))
        });
        let selected = matches.next();
        if matches.next().is_some() {
            return Err(Limit::AmbiguousRequirement);
        }
        // A failure stops original discovery. An earlier duplicate still wins.
        if let Some(failure) = self.failure {
            return Err(failure);
        }
        let (document, required_return) = selected.ok_or(Limit::RequirementUnavailable)?;
        compare_requirement(document, required_return, link, owner, evidence)
    }
}

fn compare_requirement(
    document: &CapturedReturnContract<'_>,
    required_return: bool,
    link: &LinkedNativeCallable,
    owner: &SourceOwnership,
    evidence: ReturnEvidence<'_>,
) -> Result<BoundNativeReturnComparison, NativeReturnComparisonLimitation> {
    use NativeReturnComparisonLimitation as Limit;

    let CapturedReturnContract {
        owner: contract,
        bytes,
        ..
    } = document;
    if contract.module() != owner.owner() {
        return Err(Limit::ForeignContractOwner);
    }
    let observed_return = match evidence {
        ReturnEvidence::IsolatedBody => compare_native_boolean_return(link.body(), required_return),
        ReturnEvidence::ComposedCalls(Some(NativeBooleanCallEvaluation::Complete {
            occurrence,
            parameters,
            returns,
            ..
        })) if occurrence == link.body().binding() && parameters.is_empty() => {
            match returns.as_slice() {
                [value] if *value == required_return => NativeBooleanReturn::MatchesRequiredValue,
                [_] => NativeBooleanReturn::ExcludesRequiredValue,
                _ => NativeBooleanReturn::Unresolved,
            }
        }
        ReturnEvidence::ComposedCalls(_) => NativeBooleanReturn::Unresolved,
    };
    Ok(BoundNativeReturnComparison {
        author: owner.owner().into(),
        contract_path: contract.path().into(),
        contract_ref: sha256(bytes),
        required_return,
        observed_return,
    })
}
