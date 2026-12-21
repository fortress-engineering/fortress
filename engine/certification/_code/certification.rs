//! Content-addressed evidence, snapshot certification, and Verified BFG semantics.
//!
//! Certification consumes conclusions from the semantic stack. It never
//! re-evaluates their underlying meaning. The types in this module deliberately
//! distinguish authored authority, observed implementation, static proof,
//! executed verification, and trusted assertions.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::error::Error;
use std::fmt::{self, Display, Formatter};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::finding::{
    Defeater, DefeaterError, DefeaterKind, DefeaterRetirementCondition, DefeaterScope,
    DefeaterScopeKind, DefeaterStrength,
};
use crate::profile::{RequiredEvidenceClass, RequiredEvidenceDescriptor};

/// Evidence Graph schema version.
pub const EVIDENCE_GRAPH_SCHEMA_VERSION: u16 = 2;
/// Certification Profile schema version.
pub const CERTIFICATION_PROFILE_SCHEMA_VERSION: u16 = 1;
/// Certification result schema version.
pub const CERTIFICATION_SCHEMA_VERSION: u16 = 1;
/// Verified Behavioral Flow Graph schema version.
pub const VERIFIED_BFG_SCHEMA_VERSION: u16 = 1;
/// Certification semantic implementation version.
pub const CERTIFICATION_SEMANTIC_VERSION: &str = "2.0.0";
/// Canonical full-snapshot profile identity.
pub const FULL_SNAPSHOT_PROFILE_ID: &str = "CERT-FULL-SNAPSHOT-V1";
/// Semantic artifact kinds mandatory for full-snapshot certification.
pub const MANDATORY_SEMANTIC_ARTIFACTS: [&str; 11] = [
    "ccg",
    "environmental_analysis",
    "information_flow",
    "intended_bfg",
    "psm",
    "realized_bfg",
    "reference_resolution",
    "semantic_analysis",
    "semantic_conformance",
    "source_artifact_model",
    "state_effect",
];

/// Closed evidence-authority vocabulary.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EvidenceClass {
    /// Authored or canonically derived semantic authority.
    Authority,
    /// Snapshot-bound implementation observation.
    Observation,
    /// Deterministic proof produced by a semantic evaluator.
    StaticProof,
    /// Actual eligible test-suite execution evidence.
    ExecutedTest,
    /// Actual execution evidence for a bound generated scenario.
    ExecutedScenario,
    /// Explicitly trusted assertion, never relabeled as proof.
    TrustedAssertion,
    /// Derived condition that defeats favorability or limits authority.
    Defeater,
    /// Deterministic aggregation over other evidence.
    Aggregate,
}

/// Result vocabulary carried by evidence nodes.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EvidenceResult {
    /// The evidenced proposition holds.
    Pass,
    /// Current evidence proves the proposition false.
    Fail,
    /// The producing analyzer cannot establish the proposition.
    Unsupported,
    /// The evidence or authority is invalid.
    Invalid,
    /// The evidence is an observed fact without a truth verdict.
    Observed,
    /// The evidence is an explicitly trusted assertion.
    Asserted,
}

/// Immutable content-addressed evidence node.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct EvidenceNode {
    id: String,
    kind: String,
    subject: String,
    result: EvidenceResult,
    inputs: Vec<String>,
    producer: String,
    producer_semantic_version: String,
    evidence_class: EvidenceClass,
    payload: Value,
}

#[derive(Serialize)]
struct EvidenceNodeBody<'a> {
    kind: &'a str,
    subject: &'a str,
    result: EvidenceResult,
    inputs: &'a [String],
    producer: &'a str,
    producer_semantic_version: &'a str,
    evidence_class: EvidenceClass,
    payload: &'a Value,
}

impl EvidenceNode {
    /// Creates a canonical node and derives its immutable identity.
    ///
    /// # Errors
    ///
    /// Returns [`CertificationError`] for empty identities or non-canonical
    /// input ordering.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        kind: impl Into<String>,
        subject: impl Into<String>,
        result: EvidenceResult,
        mut inputs: Vec<String>,
        producer: impl Into<String>,
        producer_semantic_version: impl Into<String>,
        evidence_class: EvidenceClass,
        payload: Value,
    ) -> Result<Self, CertificationError> {
        let kind = kind.into();
        let subject = subject.into();
        let producer = producer.into();
        let producer_semantic_version = producer_semantic_version.into();
        if kind.is_empty()
            || subject.is_empty()
            || producer.is_empty()
            || producer_semantic_version.is_empty()
        {
            return Err(CertificationError::EmptyNodeField);
        }
        inputs.sort();
        inputs.dedup();
        let id = digest_json(&EvidenceNodeBody {
            kind: &kind,
            subject: &subject,
            result,
            inputs: &inputs,
            producer: &producer,
            producer_semantic_version: &producer_semantic_version,
            evidence_class,
            payload: &payload,
        })?;
        Ok(Self {
            id,
            kind,
            subject,
            result,
            inputs,
            producer,
            producer_semantic_version,
            evidence_class,
            payload,
        })
    }

    /// Returns the content-addressed node identity.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }
    /// Returns the evidence kind.
    #[must_use]
    pub fn kind(&self) -> &str {
        &self.kind
    }
    /// Returns the semantic subject.
    #[must_use]
    pub fn subject(&self) -> &str {
        &self.subject
    }
    /// Returns the node result.
    #[must_use]
    pub const fn result(&self) -> EvidenceResult {
        self.result
    }
    /// Returns the immutable dependency references.
    #[must_use]
    pub fn inputs(&self) -> &[String] {
        &self.inputs
    }
    /// Returns the evidence authority class.
    #[must_use]
    pub const fn evidence_class(&self) -> EvidenceClass {
        self.evidence_class
    }

    fn recompute_id(&self) -> Result<String, CertificationError> {
        digest_json(&EvidenceNodeBody {
            kind: &self.kind,
            subject: &self.subject,
            result: self.result,
            inputs: &self.inputs,
            producer: &self.producer,
            producer_semantic_version: &self.producer_semantic_version,
            evidence_class: self.evidence_class,
            payload: &self.payload,
        })
    }
}

/// Deterministic content-addressed Evidence DAG.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct EvidenceGraph {
    #[serde(rename = "$schema")]
    schema: String,
    schema_version: u16,
    subject: String,
    standard: StandardIdentity,
    profile: ProfileIdentity,
    nodes: Vec<EvidenceNode>,
    root_obligations: Vec<String>,
    coverage: EvidenceCoverage,
    provenance: Vec<String>,
}

impl EvidenceGraph {
    /// Creates, sorts, and validates a graph.
    ///
    /// # Errors
    ///
    /// Returns [`CertificationError`] when any DAG invariant fails.
    pub fn new(
        subject: impl Into<String>,
        standard: StandardIdentity,
        profile: ProfileIdentity,
        mut nodes: Vec<EvidenceNode>,
        mut root_obligations: Vec<String>,
        provenance: Vec<String>,
    ) -> Result<Self, CertificationError> {
        nodes.sort_by(|left, right| left.id.cmp(&right.id));
        root_obligations.sort();
        root_obligations.dedup();
        let coverage = EvidenceCoverage::from_nodes(&nodes);
        let graph = Self {
            schema: "urn:fortress:schema:v2:evidence-graph".into(),
            schema_version: EVIDENCE_GRAPH_SCHEMA_VERSION,
            subject: subject.into(),
            standard,
            profile,
            nodes,
            root_obligations,
            coverage,
            provenance,
        };
        graph.validate()?;
        Ok(graph)
    }

    /// Validates content identities, references, ordering, and acyclicity.
    ///
    /// # Errors
    ///
    /// Returns a normalized structural or cryptographic validation error.
    pub fn validate(&self) -> Result<(), CertificationError> {
        if self.schema_version != EVIDENCE_GRAPH_SCHEMA_VERSION {
            return Err(CertificationError::InvalidSchemaVersion(
                self.schema_version,
            ));
        }
        let mut previous: Option<&str> = None;
        let mut by_id = BTreeMap::new();
        let mut semantic_nodes = BTreeMap::new();
        for node in &self.nodes {
            if previous.is_some_and(|value| value > node.id()) {
                return Err(CertificationError::NonCanonicalNodeOrdering);
            }
            previous = Some(node.id());
            if node.inputs.windows(2).any(|pair| pair[0] >= pair[1]) {
                return Err(CertificationError::NonCanonicalInputOrdering(
                    node.id.clone(),
                ));
            }
            if by_id.insert(node.id.as_str(), node).is_some() {
                return Err(CertificationError::DuplicateNode(node.id.clone()));
            }
            let semantic_key = (node.kind.as_str(), node.subject.as_str());
            if let Some(previous_id) = semantic_nodes.insert(semantic_key, node.id.as_str())
                && previous_id != node.id()
            {
                return Err(CertificationError::ConflictingSemanticNode {
                    kind: node.kind.clone(),
                    subject: node.subject.clone(),
                });
            }
        }
        for node in &self.nodes {
            for input in &node.inputs {
                if !by_id.contains_key(input.as_str()) {
                    return Err(CertificationError::MissingInput {
                        node: node.id.clone(),
                        input: input.clone(),
                    });
                }
            }
        }
        for root in &self.root_obligations {
            if !by_id.contains_key(root.as_str()) {
                return Err(CertificationError::MissingRoot(root.clone()));
            }
        }
        validate_acyclic(&self.nodes)?;
        for node in &self.nodes {
            if node.recompute_id()? != node.id {
                return Err(CertificationError::NodeDigestMismatch(node.id.clone()));
            }
        }
        Ok(())
    }

    /// Returns nodes in content-address order.
    #[must_use]
    pub fn nodes(&self) -> &[EvidenceNode] {
        &self.nodes
    }
    /// Returns root obligation references.
    #[must_use]
    pub fn root_obligations(&self) -> &[String] {
        &self.root_obligations
    }
    /// Returns the exact source subject digest.
    #[must_use]
    pub fn subject(&self) -> &str {
        &self.subject
    }
    /// Returns counts by evidence class.
    #[must_use]
    pub const fn coverage(&self) -> &EvidenceCoverage {
        &self.coverage
    }

    /// Derives every node transitively affected by changed node identities.
    #[must_use]
    pub fn affected(&self, changed: &BTreeSet<String>) -> BTreeSet<String> {
        let mut reverse: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for node in &self.nodes {
            for input in &node.inputs {
                reverse.entry(input).or_default().push(node.id());
            }
        }
        let mut affected = changed.clone();
        let mut queue: VecDeque<String> = changed.iter().cloned().collect();
        while let Some(current) = queue.pop_front() {
            if let Some(dependents) = reverse.get(current.as_str()) {
                for dependent in dependents {
                    if affected.insert((*dependent).to_owned()) {
                        queue.push_back((*dependent).to_owned());
                    }
                }
            }
        }
        affected
    }

    /// Serializes canonical pretty JSON with one trailing newline.
    ///
    /// # Errors
    ///
    /// Returns a JSON serialization error.
    pub fn to_json_pretty(&self) -> Result<String, serde_json::Error> {
        canonical_pretty(self)
    }
}

/// Standard identity bound into evidence.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct StandardIdentity {
    /// Stable Standard identity.
    pub id: String,
    /// Exact Standard edition.
    pub edition: String,
}

/// Certification profile identity bound into evidence.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ProfileIdentity {
    /// Stable profile identity.
    pub id: String,
    /// Exact profile schema/semantic version.
    pub version: u16,
}

/// Evidence counts by authority class.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct EvidenceCoverage {
    /// Authority nodes.
    pub authority: usize,
    /// Observation nodes.
    pub observation: usize,
    /// Static proof nodes.
    pub static_proof: usize,
    /// Executed test nodes.
    pub executed_test: usize,
    /// Executed scenario nodes.
    pub executed_scenario: usize,
    /// Trusted assertion nodes.
    pub trusted_assertion: usize,
    /// Derived defeater nodes.
    pub defeater: usize,
    /// Aggregate nodes.
    pub aggregate: usize,
}

impl EvidenceCoverage {
    fn from_nodes(nodes: &[EvidenceNode]) -> Self {
        let mut value = Self::default();
        for node in nodes {
            match node.evidence_class {
                EvidenceClass::Authority => value.authority += 1,
                EvidenceClass::Observation => value.observation += 1,
                EvidenceClass::StaticProof => value.static_proof += 1,
                EvidenceClass::ExecutedTest => value.executed_test += 1,
                EvidenceClass::ExecutedScenario => value.executed_scenario += 1,
                EvidenceClass::TrustedAssertion => value.trusted_assertion += 1,
                EvidenceClass::Defeater => value.defeater += 1,
                EvidenceClass::Aggregate => value.aggregate += 1,
            }
        }
        value
    }
}

/// Exact certification aggregate status.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CertificationStatus {
    /// Every mandatory obligation has sufficient current evidence.
    Pass,
    /// Required evidence is absent or unsupported.
    Missing,
    /// Evidence is valid but bound to previous inputs.
    Stale,
    /// Current valid evidence proves a mandatory obligation false.
    Fail,
    /// Profile or evidence structure is invalid.
    Invalid,
}

impl CertificationStatus {
    /// Combines statuses using `INVALID > FAIL > STALE > MISSING > PASS`.
    #[must_use]
    pub fn aggregate(values: impl IntoIterator<Item = Self>) -> Self {
        values.into_iter().max().unwrap_or(Self::Pass)
    }
}

/// Canonical obligation kind.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CertificationObligationKind {
    /// Applicable Standard rule.
    StandardRule,
    /// Feature Requirement verification chain.
    FeatureRequirement,
    /// Behavioral realization coherence.
    BehavioralRealization,
    /// Behavioral verification obligation.
    BehavioralVerification,
    /// Environmental scenario obligation.
    EnvironmentalVerification,
    /// Semantic artifact freshness.
    ArtifactFreshness,
    /// Evidence explicitly required by a selected assurance profile.
    AssuranceEvidence,
}

/// One deterministic certification obligation and its supporting evidence.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct CertificationObligation {
    /// Obligation kind.
    pub kind: CertificationObligationKind,
    /// Stable semantic subject.
    pub subject: String,
    /// Accepted evidence classes.
    pub required_evidence_classes: Vec<EvidenceClass>,
    /// Content-addressed supporting evidence references.
    pub evidence_refs: Vec<String>,
    /// Derived status.
    pub status: CertificationStatus,
    /// Deterministic explanation.
    pub reason: String,
}

/// Canonical certification result whose digest is the root evidence node ID.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct CertificationResult {
    #[serde(rename = "$schema")]
    schema: String,
    schema_version: u16,
    profile: ProfileIdentity,
    subject: String,
    status: CertificationStatus,
    certification_digest: String,
    evidence_graph_digest: String,
    obligations: Vec<CertificationObligation>,
    summary: CertificationSummary,
    trusted_assertion_dependencies: Vec<String>,
}

impl CertificationResult {
    /// Returns aggregate certification state.
    #[must_use]
    pub const fn status(&self) -> CertificationStatus {
        self.status
    }
    /// Returns the content-addressed root digest.
    #[must_use]
    pub fn certification_digest(&self) -> &str {
        &self.certification_digest
    }
    /// Returns all root obligations.
    #[must_use]
    pub fn obligations(&self) -> &[CertificationObligation] {
        &self.obligations
    }
    /// Returns summary counts.
    #[must_use]
    pub const fn summary(&self) -> &CertificationSummary {
        &self.summary
    }
    /// Serializes canonical pretty JSON with one trailing newline.
    ///
    /// # Errors
    ///
    /// Returns a JSON serialization error.
    pub fn to_json_pretty(&self) -> Result<String, serde_json::Error> {
        canonical_pretty(self)
    }
}

/// Certification obligation counts.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct CertificationSummary {
    /// Total obligations.
    pub obligations: usize,
    /// Passing obligations.
    pub pass: usize,
    /// Failed obligations.
    pub fail: usize,
    /// Missing obligations.
    pub missing: usize,
    /// Stale obligations.
    pub stale: usize,
    /// Invalid obligations.
    pub invalid: usize,
    /// Trusted assertions in the dependency closure.
    pub trusted_assertions: usize,
}

/// Canonical certification profile.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct CertificationProfile {
    #[serde(rename = "$schema")]
    schema: String,
    schema_version: u16,
    /// Stable profile identity.
    pub id: String,
    /// Whether all applicable rules must be supported and pass.
    pub require_all_applicable_rules: bool,
    /// Whether all declared Requirement tests must execute.
    pub require_all_requirement_tests: bool,
    /// Whether opted-in behavioral realization must be coherent.
    pub require_behavioral_realization: bool,
    /// Whether generated verification obligations must execute.
    pub require_generated_verification: bool,
    /// Whether every mandatory semantic artifact must be current.
    pub require_current_artifacts: bool,
}

impl CertificationProfile {
    /// Returns the canonical full-snapshot profile.
    #[must_use]
    pub fn full_snapshot() -> Self {
        Self {
            schema: "urn:fortress:schema:v1:certification-profile".into(),
            schema_version: CERTIFICATION_PROFILE_SCHEMA_VERSION,
            id: FULL_SNAPSHOT_PROFILE_ID.into(),
            require_all_applicable_rules: true,
            require_all_requirement_tests: true,
            require_behavioral_realization: true,
            require_generated_verification: true,
            require_current_artifacts: true,
        }
    }

    /// Validates profile identity and v1 mandatory semantics.
    ///
    /// # Errors
    ///
    /// Returns [`CertificationError`] for a malformed or weakened full profile.
    pub fn validate(&self) -> Result<(), CertificationError> {
        if self.schema_version != CERTIFICATION_PROFILE_SCHEMA_VERSION || self.id.is_empty() {
            return Err(CertificationError::InvalidProfile);
        }
        if self.id == FULL_SNAPSHOT_PROFILE_ID
            && !(self.require_all_applicable_rules
                && self.require_all_requirement_tests
                && self.require_behavioral_realization
                && self.require_generated_verification
                && self.require_current_artifacts)
        {
            return Err(CertificationError::WeakenedFullProfile);
        }
        Ok(())
    }
}

/// Rust executor that checks source membership using native compiler artifacts.
pub const CARGO_ARTIFACT_EXECUTOR: &str = "fortress-cargo-artifact-executor";
/// Cargo output protocol for the artifact-aware executor.
pub const CARGO_ARTIFACT_FORMAT: &str = "--message-format=json-render-diagnostics";

/// Exact normalized Rust suite execution supplied by the execution boundary.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct RustSuiteExecution {
    /// Stable executor identity.
    pub executor: String,
    /// Executor semantic version.
    pub executor_version: String,
    /// Exact toolchain identity.
    pub toolchain: String,
    /// Exact certification source digest before and after execution.
    pub certification_source_digest: String,
    /// Digest of the eligible test inventory.
    pub test_inventory_digest: String,
    /// Whether the canonical unfiltered workspace/all-target/all-feature command ran.
    pub canonical_unfiltered: bool,
    /// Process result.
    pub passed: bool,
    /// Sorted eligible Test IDs proven included by the canonical suite.
    pub eligible_test_ids: Vec<String>,
    /// Sorted ignored Test IDs, which never satisfy execution evidence.
    pub ignored_test_ids: Vec<String>,
}

/// One governed Go Test and its native result including subtest coverage.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct GoSuiteTestExecution {
    /// Authored Fortress Test ID.
    pub id: String,
    /// Native Go import path.
    pub package: String,
    /// Top-level native Go Test name.
    pub name: String,
    /// Native result distinguishing skipped descendants of a passing parent.
    pub outcome: crate::go_suite::GoTestOutcome,
}

/// One native package's selected-file and compiled test-binary identities.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct GoSuitePackageExecution {
    /// Native import path.
    pub package: String,
    /// Exact pinned native selected-file listing digest.
    pub native_list_digest: String,
    /// Null only for a package selected without Test files by executor 0.2.0.
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub compiled_binary_digest: Option<String>,
}

/// Native execution outcome, independent of the selected inventory.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct GoSuiteOutcome {
    /// Every selected package and Test had a terminal native result.
    pub complete: bool,
    /// Every native control event was fresh.
    pub fresh: bool,
    /// Complete fresh native execution passed.
    pub passed: bool,
}
/// Controlled complete Go workspace execution supplied by the host boundary.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct GoSuiteExecution {
    /// Stable Go executor identity.
    pub executor: String,
    /// Executor semantic version.
    pub executor_version: String,
    /// Pinned Go version and target platform.
    pub toolchain: String,
    /// Exact Go executable digest.
    pub tool_digest: String,
    /// Whole-repository execution bracket identity, distinct from Snapshot.
    pub repository_digest: String,
    /// Exact ordinary Certification subject before and after execution.
    pub certification_source_digest: String,
    /// Exact native Snapshot source-view identity.
    pub source_view_digest: String,
    /// Authored authority identity selected with that source.
    pub authority_digest: String,
    /// Selected-source and governed Test mapping identity.
    pub mapping_digest: String,
    /// Native selected-file identity.
    pub selection_digest: String,
    /// Raw native Go JSON report identity.
    pub report_digest: String,
    /// Sorted complete native package paths.
    pub package_paths: Vec<String>,
    /// Native selected-file and binary identities in package order.
    pub packages: Vec<GoSuitePackageExecution>,
    /// Sorted governed Test IDs selected for execution.
    pub eligible_test_ids: Vec<String>,
    /// Go runtime skips remain eligible results, so this must be empty.
    pub ignored_test_ids: Vec<String>,
    /// Digest of the eligible/ignored inventory.
    pub test_inventory_digest: String,
    /// Host proved the complete unfiltered authored package set ran.
    pub canonical_unfiltered: bool,
    /// Terminal native execution facts.
    #[serde(flatten)]
    pub outcome: GoSuiteOutcome,
    /// Individual native terminal results, sorted by governed Test ID.
    pub tests: Vec<GoSuiteTestExecution>,
}

impl GoSuiteExecution {
    /// Validates canonical Go execution and individual result consistency.
    ///
    /// # Errors
    /// Refuses malformed identities, duplicate or incomplete inventory, and
    /// a success claim that disagrees with native Test outcomes.
    pub fn validate(&self) -> Result<(), CertificationError> {
        let mut native = BTreeSet::new();
        if self.executor.is_empty()
            || self.executor_version.is_empty()
            || !matches!(
                self.toolchain.as_str(),
                "go version go1.22.12 windows/amd64" | "go version go1.22.2 linux/amd64"
            )
            || ![
                &self.tool_digest,
                &self.repository_digest,
                &self.certification_source_digest,
                &self.source_view_digest,
                &self.authority_digest,
                &self.mapping_digest,
                &self.selection_digest,
                &self.report_digest,
            ]
            .into_iter()
            .all(|value| valid_suite_digest(value))
            || self.package_paths.is_empty()
            || !is_strictly_sorted(&self.package_paths)
            || self.packages.len() != self.package_paths.len()
            || self
                .packages
                .iter()
                .zip(&self.package_paths)
                .any(|(package, path)| {
                    package.package != *path
                        || !crate::go_suite::valid_package(path)
                        || !valid_suite_digest(&package.native_list_digest)
                        || match &package.compiled_binary_digest {
                            Some(digest) => !valid_suite_digest(digest),
                            None => {
                                self.executor != "fortress-controlled-go-executor"
                                    || self.executor_version != "0.2.0"
                            }
                        }
                })
            || self.eligible_test_ids.is_empty()
            || !is_strictly_sorted(&self.eligible_test_ids)
            || !self.ignored_test_ids.is_empty()
            || self.tests.len() != self.eligible_test_ids.len()
            || !self.outcome.complete
            || !self.outcome.fresh
            || self
                .tests
                .iter()
                .zip(&self.eligible_test_ids)
                .any(|(test, id)| {
                    test.id != *id
                        || !crate::go_suite::valid_test(&test.name)
                        || !native.insert((&test.package, &test.name))
                        || test.outcome == crate::go_suite::GoTestOutcome::Missing
                        || self
                            .package_paths
                            .binary_search(&test.package)
                            .map_or(true, |i| self.packages[i].compiled_binary_digest.is_none())
                })
            || self.outcome.passed
                != (self.outcome.complete
                    && self.outcome.fresh
                    && self
                        .tests
                        .iter()
                        .all(|test| test.outcome == crate::go_suite::GoTestOutcome::Pass))
        {
            return Err(CertificationError::InvalidSuiteExecution);
        }
        if self.test_inventory_digest
            != test_inventory_digest(&self.eligible_test_ids, &self.ignored_test_ids)
        {
            return Err(CertificationError::TestInventoryDigestMismatch);
        }
        Ok(())
    }
}

fn valid_suite_digest(value: &str) -> bool {
    value.len() == 71
        && value.starts_with("sha256:")
        && value[7..]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Snapshot-bound source and language-specific test inventory prepared before execution.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CertificationSourceIdentity {
    /// Recursion-free exact repository source digest.
    pub digest: String,
    /// Sorted enabled governed Test IDs.
    pub eligible_test_ids: Vec<String>,
    /// Sorted ignored governed Test IDs.
    pub ignored_test_ids: Vec<String>,
    /// Digest of the enabled/ignored inventory.
    pub test_inventory_digest: String,
}

impl RustSuiteExecution {
    /// Validates canonical suite semantics and deterministic inventory ordering.
    ///
    /// # Errors
    ///
    /// Returns [`CertificationError`] for ambiguous or contradictory execution evidence.
    pub fn validate(&self) -> Result<(), CertificationError> {
        if self.executor.is_empty() || self.executor_version.is_empty() || self.toolchain.is_empty()
        {
            return Err(CertificationError::InvalidSuiteExecution);
        }
        if !is_strictly_sorted(&self.eligible_test_ids)
            || !is_strictly_sorted(&self.ignored_test_ids)
        {
            return Err(CertificationError::NonCanonicalTestInventory);
        }
        if self
            .eligible_test_ids
            .iter()
            .any(|id| self.ignored_test_ids.binary_search(id).is_ok())
        {
            return Err(CertificationError::ContradictoryTestEligibility);
        }
        if self.test_inventory_digest
            != test_inventory_digest(&self.eligible_test_ids, &self.ignored_test_ids)
        {
            return Err(CertificationError::TestInventoryDigestMismatch);
        }
        Ok(())
    }
}

// The obligation evaluator consumes these normalized suite facts. Language-specific
// execution records retain their own validation, command and evidence identity.
struct NativeSuiteFacts<'a> {
    suite_node_kind: &'static str,
    test_node_kind: &'static str,
    command: Vec<String>,
    executor: &'a str,
    executor_version: &'a str,
    toolchain: &'a str,
    certification_source_digest: &'a str,
    test_inventory_digest: &'a str,
    canonical_unfiltered: bool,
    passed: bool,
    eligible_test_ids: &'a [String],
    ignored_test_ids: &'a [String],
    go_execution: Option<&'a GoSuiteExecution>,
}

impl<'a> NativeSuiteFacts<'a> {
    fn from_rust(suite: &'a RustSuiteExecution) -> Self {
        Self {
            suite_node_kind: "rust_workspace_suite_execution",
            test_node_kind: "rust_test_execution",
            command: [
                "cargo",
                "+1.97.1",
                "--config",
                "_data/cargo_config.toml",
                "test",
                "--manifest-path",
                "_data/Cargo.toml",
                "--workspace",
                "--all-targets",
                "--all-features",
            ]
            .into_iter()
            .chain((suite.executor == CARGO_ARTIFACT_EXECUTOR).then_some(CARGO_ARTIFACT_FORMAT))
            .map(str::to_owned)
            .collect(),
            executor: &suite.executor,
            executor_version: &suite.executor_version,
            toolchain: &suite.toolchain,
            certification_source_digest: &suite.certification_source_digest,
            test_inventory_digest: &suite.test_inventory_digest,
            canonical_unfiltered: suite.canonical_unfiltered,
            passed: suite.passed,
            eligible_test_ids: &suite.eligible_test_ids,
            ignored_test_ids: &suite.ignored_test_ids,
            go_execution: None,
        }
    }

    fn from_go(suite: &'a GoSuiteExecution) -> Self {
        let mut command = vec![
            "go".into(),
            "test".into(),
            "-json".into(),
            "-count=1".into(),
        ];
        command.extend(suite.package_paths.iter().cloned());
        Self {
            suite_node_kind: "go_workspace_suite_execution",
            test_node_kind: "go_test_execution",
            command,
            executor: &suite.executor,
            executor_version: &suite.executor_version,
            toolchain: &suite.toolchain,
            certification_source_digest: &suite.certification_source_digest,
            test_inventory_digest: &suite.test_inventory_digest,
            canonical_unfiltered: suite.canonical_unfiltered,
            passed: suite.outcome.passed,
            eligible_test_ids: &suite.eligible_test_ids,
            ignored_test_ids: &suite.ignored_test_ids,
            go_execution: Some(suite),
        }
    }
}

/// One applicable rule result supplied by the canonical rule engine.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuleEvidenceInput {
    /// Rule identity.
    pub rule_id: String,
    /// PASS, FAIL, UNSUPPORTED, or INVALID result.
    pub result: EvidenceResult,
    /// Whether the proof binds the current certification subject.
    pub current: bool,
    /// Normalized finding fingerprints.
    pub finding_fingerprints: Vec<String>,
    /// Lifecycle, disposition, and enforcement context without changing result.
    pub finding_governance: Vec<crate::finding_governance::GovernedFinding>,
    /// Exact semantic input evidence refs.
    pub input_refs: Vec<String>,
}

/// One canonical semantic artifact reference.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ArtifactEvidenceInput {
    /// Artifact semantic kind.
    pub kind: String,
    /// Canonical artifact digest.
    pub digest: String,
    /// Artifact schema identity/version.
    pub schema: String,
    /// Whether it was regenerated from current inputs.
    pub current: bool,
    /// Upstream evidence refs.
    pub input_refs: Vec<String>,
    /// Whether this artifact is observation rather than proof/authority.
    pub evidence_class: EvidenceClass,
    /// Explicit unsupported coverage labels.
    pub unsupported: Vec<String>,
}

/// One Feature Requirement and all its declared tests.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RequirementEvidenceInput {
    /// Owning Feature identity.
    pub feature_id: String,
    /// Requirement identity.
    pub requirement_id: String,
    /// Declared required Test IDs.
    pub test_ids: Vec<String>,
}

/// Generated verification obligation category.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum GeneratedVerificationKind {
    /// Behavioral checkpoint/edge/dominator obligation.
    Behavioral,
    /// Environmental fault/outcome scenario.
    Environmental,
}

/// One current generated verification obligation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GeneratedVerificationInput {
    /// Stable obligation identity.
    pub id: String,
    /// Owning Testing Module.
    pub testing_module: String,
    /// Behavioral or environmental provenance.
    pub kind: GeneratedVerificationKind,
    /// Related checkpoint/edge/scenario subjects.
    pub targets: Vec<String>,
}

/// Distributed mapping from one generated obligation to owned Test IDs.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct VerificationBinding {
    /// Binding-owning Testing Module.
    pub testing_module: String,
    /// Current generated obligation identity.
    pub obligation: String,
    /// Sorted Test IDs owned by the Testing Module.
    pub tests: Vec<String>,
}

/// Opted-in behavioral realization aggregate.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BehavioralRealizationEvidenceInput {
    /// Feature identity.
    pub feature: String,
    /// Whether current static semantics prove coherent realization.
    pub coherent: bool,
    /// Exact static proof artifact ref.
    pub evidence_ref: String,
}

/// Explicit trusted assertion dependency.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrustedAssertionInput {
    /// Stable assertion subject.
    pub subject: String,
    /// Authority kind such as endorsement, declassification, or atomicity.
    pub kind: String,
    /// Exact contract provenance.
    pub provenance: String,
}

/// Complete already-derived evidence inputs consumed by Certification.
#[derive(Clone, Debug)]
pub struct CertificationInput<S = RustSuiteExecution> {
    /// Project identity.
    pub project_id: String,
    /// Exact certification source digest.
    pub source_digest: String,
    /// Standard identity/edition.
    pub standard: StandardIdentity,
    /// Digest of optional authored finding baseline/exception authority.
    pub finding_governance_digest: Option<String>,
    /// Certification profile.
    pub profile: CertificationProfile,
    /// Current semantic artifacts.
    pub artifacts: Vec<ArtifactEvidenceInput>,
    /// Current semantic defeaters derived by canonical upstream evaluators.
    pub defeaters: Vec<Defeater>,
    /// Complete sorted applicable Standard rule identities.
    pub applicable_rules: Vec<String>,
    /// Exact requirement manifest emitted by selected assurance profiles.
    pub assurance_requirements: Vec<RequiredEvidenceDescriptor>,
    /// Requirement identities with current qualifying evidence.
    pub available_assurance_evidence: BTreeSet<String>,
    /// Applicable Standard rule evaluations.
    pub rules: Vec<RuleEvidenceInput>,
    /// Feature Requirements.
    pub requirements: Vec<RequirementEvidenceInput>,
    /// Current language-specific canonical suite execution result.
    pub suite_execution: S,
    /// Opted-in realization results.
    pub behavioral_realizations: Vec<BehavioralRealizationEvidenceInput>,
    /// Generated verification obligations.
    pub generated_verification: Vec<GeneratedVerificationInput>,
    /// Distributed verification bindings.
    pub verification_bindings: Vec<VerificationBinding>,
    /// Trusted assertion dependencies.
    pub trusted_assertions: Vec<TrustedAssertionInput>,
    /// Intended/realized Feature projection used only for Verified BFG.
    pub behavioral_projection: Vec<BehavioralProjectionInput>,
}

/// Minimal meaningful Feature projection consumed by Verified BFG generation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BehavioralProjectionInput {
    /// Feature identity.
    pub feature: String,
    /// Checkpoint identities.
    pub checkpoints: Vec<String>,
    /// Intended edges `(source, target)`.
    pub intended_edges: Vec<(String, String)>,
    /// Realized checkpoint identities.
    pub realized_checkpoints: Vec<String>,
    /// Realized edges `(source, target)`.
    pub realized_edges: Vec<(String, String)>,
    /// Whether realization is contradicted.
    pub contradicted: bool,
}

/// Complete deterministic certification products.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CertificationProducts {
    /// Content-addressed evidence graph.
    pub evidence_graph: EvidenceGraph,
    /// Profile result.
    pub certification: CertificationResult,
    /// Evidence-aware behavioral projection.
    pub verified_bfg: VerifiedBehavioralFlowGraph,
}

impl CertificationProducts {
    /// Retains original assessment inputs as a non-authoritative observation.
    /// This changes the graph's content identity, never its obligation decisions
    /// or historical root. It does not authenticate producer assertions.
    ///
    /// # Errors
    /// Rejects malformed bindings, duplicate semantic nodes or invalid graphs.
    pub fn retain_assessment_replay(
        &mut self,
        application: &crate::application::ApplicationAssessment,
        authority: &Value,
        audit: &Value,
    ) -> Result<(), CertificationError> {
        if application.declaration.binding.subject_ref != self.evidence_graph.subject {
            return Err(CertificationError::InvalidSuiteExecution);
        }
        let Some(replay) = &application.portable_replay else {
            return Ok(());
        };
        let mut nodes = self.evidence_graph.nodes.clone();
        nodes.push(EvidenceNode::new(
            "assessment_replay",
            &self.evidence_graph.subject,
            EvidenceResult::Observed,
            Vec::new(),
            "fortress-certification",
            CERTIFICATION_SEMANTIC_VERSION,
            EvidenceClass::Observation,
            json!({"replay": replay, "authority": authority, "audit": audit}),
        )?);
        self.evidence_graph = EvidenceGraph::new(
            &self.evidence_graph.subject,
            self.evidence_graph.standard.clone(),
            self.evidence_graph.profile.clone(),
            nodes,
            self.evidence_graph.root_obligations.clone(),
            self.evidence_graph.provenance.clone(),
        )?;
        self.certification.evidence_graph_digest =
            digest_bytes(self.evidence_graph.to_json_pretty()?.as_bytes());
        Ok(())
    }
}

/// Retains application assessment inputs without manufacturing implementation
/// certification, execution evidence or producer authentication.
/// # Errors
/// Rejects absent replay data, invalid graph identities or serialization.
pub fn application_replay_graph(
    application: &crate::application::ApplicationAssessment,
    standard: StandardIdentity,
    authority: &Value,
    audit: &Value,
) -> Result<EvidenceGraph, CertificationError> {
    let replay = application
        .portable_replay
        .as_ref()
        .ok_or(CertificationError::InvalidSuiteExecution)?;
    let node = EvidenceNode::new(
        "assessment_replay",
        &application.declaration.binding.subject_ref,
        EvidenceResult::Observed,
        Vec::new(),
        "fortress-certification",
        CERTIFICATION_SEMANTIC_VERSION,
        EvidenceClass::Observation,
        json!({"replay": replay, "authority": authority, "audit": audit}),
    )?;
    EvidenceGraph::new(
        &application.declaration.binding.subject_ref,
        standard,
        ProfileIdentity {
            id: application.assessment.profile_digest.clone(),
            version: 1,
        },
        vec![node],
        Vec::new(),
        vec![
            "Application reporting only; no implementation certification or execution is asserted."
                .into(),
        ],
    )
}

/// Compiles the Evidence DAG, certification aggregate, and Verified BFG.
///
/// # Errors
///
/// Returns [`CertificationError`] for invalid profile, suite evidence, node
/// graph, duplicate inputs, or conflicting bindings.
#[allow(clippy::too_many_lines)]
pub fn compile_certification(
    input: &CertificationInput,
) -> Result<CertificationProducts, CertificationError> {
    input.suite_execution.validate()?;
    compile_certification_internal(
        input,
        None,
        &ExternalRequirements::new(),
        None,
        Some(&NativeSuiteFacts::from_rust(&input.suite_execution)),
        None,
    )
}

/// Compiles the shared Certification obligations from controlled Go suite evidence.
///
/// # Errors
/// Refuses malformed Go evidence, invalid static inputs or conflicting bindings.
pub fn compile_certification_go(
    input: &CertificationInput<GoSuiteExecution>,
) -> Result<CertificationProducts, CertificationError> {
    input.suite_execution.validate()?;
    compile_certification_internal(
        input,
        None,
        &ExternalRequirements::new(),
        None,
        Some(&NativeSuiteFacts::from_go(&input.suite_execution)),
        None,
    )
}

/// Adds the exact controlled Go reporting to the shared Evidence DAG.
///
/// # Errors
/// Refuses any source, inventory, binding or normalized envelope substitution.
pub fn compile_certification_go_with_provider(
    input: &CertificationInput<GoSuiteExecution>,
    source: &CertificationSourceIdentity,
    binding: &crate::declaration::DeclarationBinding,
    envelope: &crate::provider::EvidenceEnvelope,
) -> Result<CertificationProducts, CertificationError> {
    compile_certification_go_with_pending_native(
        input,
        None,
        &ExternalRequirements::new(),
        Some((source, binding, envelope)),
    )
}

// The repository compiler retains externally verified obligations as Missing
// until an independent native provider for each obligation is admitted.
pub(crate) fn compile_certification_go_with_pending_native(
    input: &CertificationInput<GoSuiteExecution>,
    content: Option<serde_json::Value>,
    pending: &ExternalRequirements,
    provider: Option<(
        &CertificationSourceIdentity,
        &crate::declaration::DeclarationBinding,
        &crate::provider::EvidenceEnvelope,
    )>,
) -> Result<CertificationProducts, CertificationError> {
    if let Some((source, binding, envelope)) = provider {
        if source.digest != input.source_digest || binding.subject_ref != input.source_digest {
            return Err(CertificationError::Provider(
                crate::provider::ProviderError::Invalid("current source differs".into()),
            ));
        }
        let (expected, _) =
            crate::provider::normalize_controlled_go(&input.suite_execution, source, binding)
                .map_err(CertificationError::Provider)?;
        if &expected != envelope {
            return Err(CertificationError::Provider(
                crate::provider::ProviderError::Invalid(
                    "common envelope differs from controlled Go execution".into(),
                ),
            ));
        }
    }
    input.suite_execution.validate()?;
    compile_certification_internal(
        input,
        provider.map(|(_, _, envelope)| envelope),
        pending,
        content,
        Some(&NativeSuiteFacts::from_go(&input.suite_execution)),
        None,
    )
}

// Repository Certification verifies both authority domains before admitting
// the controlled Go envelope to the common Evidence DAG.
#[allow(clippy::too_many_arguments)]
pub(crate) fn compile_certification_go_with_reconciled_provider(
    cargo: Option<(&RustSuiteExecution, &CertificationSourceIdentity)>,
    input: &CertificationInput<GoSuiteExecution>,
    content: Option<serde_json::Value>,
    pending: &ExternalRequirements,
    source: &CertificationSourceIdentity,
    binding: &crate::declaration::DeclarationBinding,
    expected_authored_authority: &str,
    expected_application_authority: &str,
    envelope: &crate::provider::EvidenceEnvelope,
) -> Result<CertificationProducts, CertificationError> {
    if source.digest != input.source_digest || binding.subject_ref != input.source_digest {
        return Err(CertificationError::Provider(
            crate::provider::ProviderError::Invalid("current source differs".into()),
        ));
    }
    let (expected, _) = crate::provider::normalize_controlled_go_reconciled(
        &input.suite_execution,
        source,
        binding,
        expected_authored_authority,
        expected_application_authority,
    )
    .map_err(CertificationError::Provider)?;
    if &expected != envelope {
        return Err(CertificationError::Provider(
            crate::provider::ProviderError::Invalid(
                "common envelope differs from controlled Go execution".into(),
            ),
        ));
    }
    input.suite_execution.validate()?;
    let secondary = cargo
        .map(|(execution, inventory)| {
            if inventory.digest != input.source_digest
                || execution.executor != CARGO_ARTIFACT_EXECUTOR
                || execution.toolchain != "1.97.1"
                || !execution.canonical_unfiltered
                || inventory.eligible_test_ids.is_empty()
            {
                return Err(CertificationError::InvalidSuiteExecution);
            }
            let (envelope, _) =
                crate::provider::normalize_controlled_cargo(execution, inventory, binding)
                    .map_err(CertificationError::Provider)?;
            Ok((execution, envelope))
        })
        .transpose()?;
    compile_certification_internal(
        input,
        Some(envelope),
        pending,
        content,
        Some(&NativeSuiteFacts::from_go(&input.suite_execution)),
        secondary.as_ref(),
    )
}

/// Adds the exact common controlled-Cargo reporting to the existing Evidence
/// DAG without replacing any mandatory unfiltered execution or inventory gate.
/// The additional node is an observation, never new authentication authority.
///
/// # Errors
/// Rejects reporting that differs from the independently compiled source,
/// inventory, application context or original controlled execution record.
pub fn compile_certification_with_provider(
    input: &CertificationInput,
    source: &CertificationSourceIdentity,
    binding: &crate::declaration::DeclarationBinding,
    envelope: &crate::provider::EvidenceEnvelope,
) -> Result<CertificationProducts, CertificationError> {
    compile_certification_with_pending_native(
        input,
        None,
        &ExternalRequirements::new(),
        Some((source, binding, envelope)),
    )
}

type ControlledProviderInput<'a> = (
    &'a CertificationSourceIdentity,
    &'a crate::declaration::DeclarationBinding,
    &'a crate::provider::EvidenceEnvelope,
);

// Preserve the controlled Cargo suite and independent external assessment.
pub(crate) fn compile_certification_with_pending_native(
    input: &CertificationInput,
    content: Option<serde_json::Value>,
    pending: &ExternalRequirements,
    provider: Option<ControlledProviderInput<'_>>,
) -> Result<CertificationProducts, CertificationError> {
    if let Some((source, binding, envelope)) = provider {
        if source.digest != input.source_digest || binding.subject_ref != input.source_digest {
            return Err(CertificationError::Provider(
                crate::provider::ProviderError::Invalid("current source differs".into()),
            ));
        }
        let (expected, _) =
            crate::provider::normalize_controlled_cargo(&input.suite_execution, source, binding)
                .map_err(CertificationError::Provider)?;
        if &expected != envelope {
            return Err(CertificationError::Provider(
                crate::provider::ProviderError::Invalid(
                    "common envelope differs from controlled execution".into(),
                ),
            ));
        }
    }
    input.suite_execution.validate()?;
    compile_certification_internal(
        input,
        provider.map(|(_, _, envelope)| envelope),
        pending,
        content,
        Some(&NativeSuiteFacts::from_rust(&input.suite_execution)),
        None,
    )
}

fn append_native_suite<S: Serialize>(
    project_id: &str,
    source_ref: &str,
    execution: &S,
    provider: Option<&crate::provider::EvidenceEnvelope>,
    suite_facts: &NativeSuiteFacts<'_>,
    nodes: &mut Vec<EvidenceNode>,
    test_refs: &mut BTreeMap<String, String>,
) -> Result<String, CertificationError> {
    let mut suite_inputs = vec![source_ref.to_owned()];
    if let Some(envelope) = provider {
        let provider_node_kind = if suite_facts.go_execution.is_some() {
            "controlled_go_provider_envelope"
        } else {
            "controlled_cargo_provider_envelope"
        };
        let node = EvidenceNode::new(
            provider_node_kind,
            project_id,
            EvidenceResult::Observed,
            vec![source_ref.to_owned()],
            "fortress-provider-normalizer",
            crate::provider::PROVIDER_SEMANTIC_VERSION,
            EvidenceClass::Observation,
            json!({"envelope":envelope,"raw_execution_record":execution}),
        )?;
        suite_inputs.push(node.id.clone());
        suite_inputs.sort();
        nodes.push(node);
    }
    let mut suite_payload = json!({
        "command": &suite_facts.command,
        "toolchain": suite_facts.toolchain,
        "certification_source_digest": suite_facts.certification_source_digest,
        "test_inventory_digest": suite_facts.test_inventory_digest,
        "canonical_unfiltered": suite_facts.canonical_unfiltered,
        "eligible_test_ids": suite_facts.eligible_test_ids,
        "ignored_test_ids": suite_facts.ignored_test_ids,
    });
    if let Some(go_execution) = suite_facts.go_execution {
        suite_payload["go_execution"] = json!(go_execution);
    }
    let suite = EvidenceNode::new(
        suite_facts.suite_node_kind,
        project_id,
        if suite_facts.passed {
            EvidenceResult::Pass
        } else {
            EvidenceResult::Fail
        },
        suite_inputs,
        suite_facts.executor,
        suite_facts.executor_version,
        EvidenceClass::ExecutedTest,
        suite_payload,
    )?;
    let suite_ref = suite.id.clone();
    nodes.push(suite);
    let suite_sufficient = suite_facts.passed && suite_facts.canonical_unfiltered;
    if suite_sufficient {
        for test_id in suite_facts.eligible_test_ids {
            let node = EvidenceNode::new(
                suite_facts.test_node_kind,
                test_id,
                EvidenceResult::Pass,
                vec![suite_ref.clone()],
                suite_facts.executor,
                suite_facts.executor_version,
                EvidenceClass::ExecutedTest,
                json!({"derivation": "eligible member of successful canonical unfiltered suite"}),
            )?;
            test_refs.insert(test_id.clone(), node.id.clone());
            nodes.push(node);
        }
    }

    Ok(suite_ref)
}

// A required entry without a selected assessment remains Missing. Only
// Snapshot's application assessor supplies decisions, never a caller verdict.
pub(crate) type ExternalRequirements = BTreeMap<String, Option<EvidenceNode>>;

pub(crate) fn external_requirements<'a>(
    required: impl Iterator<Item = &'a str>,
    application: &crate::application::ApplicationAssessment,
) -> Result<ExternalRequirements, CertificationError> {
    use crate::assessment::AssessmentDecision;
    let assessment = &application.assessment;
    let selected = application
        .evidence_inputs
        .as_ref()
        .is_some_and(|inputs| !inputs.selected.is_empty());
    let digest = if selected {
        Some(digest_bytes(
            &assessment
                .to_canonical_bytes()
                .map_err(|_| CertificationError::InvalidSuiteExecution)?,
        ))
    } else {
        None
    };
    let mut result = ExternalRequirements::new();
    for subject in required {
        let Some(ref digest) = digest else {
            result.insert(subject.to_owned(), None);
            continue;
        };
        let id = format!("external-verification:{subject}");
        let i = assessment
            .obligations
            .binary_search_by(|o| o.id.cmp(&id))
            .map_err(|_| CertificationError::InvalidSuiteExecution)?;
        let outcome = &assessment.obligations[i];
        let verdict = match outcome.decision {
            AssessmentDecision::Satisfied => EvidenceResult::Pass,
            AssessmentDecision::NotSatisfied => EvidenceResult::Fail,
            AssessmentDecision::NotEvaluable => EvidenceResult::Unsupported,
            AssessmentDecision::Invalid => EvidenceResult::Invalid,
        };
        let node = EvidenceNode::new(
            "external_verification",
            subject,
            verdict,
            Vec::new(),
            "fortress-certification",
            CERTIFICATION_SEMANTIC_VERSION,
            EvidenceClass::ExecutedTest,
            json!({"profile_assessment_digest":digest,"obligation":outcome}),
        )?;
        result.insert(subject.to_owned(), Some(node));
    }
    Ok(result)
}

/// Only the shared snapshot evaluator establishes positive content-only scope.
pub(crate) fn compile_content_certification<S: Serialize>(
    input: &CertificationInput<S>,
    pending: &ExternalRequirements,
) -> Result<CertificationProducts, CertificationError> {
    if !crate::standard::supports_content(&input.standard.edition)
        || !pending.is_empty()
        || !input.requirements.is_empty()
        || !input.behavioral_realizations.is_empty()
        || !input.generated_verification.is_empty()
        || !input.verification_bindings.is_empty()
        || ![
            "REPO-MODULE-001",
            "REPO-DOCS-001",
            "REPO-REFERENCE-001",
            "CONTRACT-COHERENCY-001",
        ]
        .iter()
        .all(|id| input.applicable_rules.iter().any(|rule| rule == id))
    {
        return Err(CertificationError::InvalidSuiteExecution);
    }
    compile_certification_internal(
        input,
        None,
        pending,
        Some(serde_json::to_value(&input.suite_execution)?),
        None,
        None,
    )
}

#[allow(clippy::too_many_lines)]
fn compile_certification_internal<S: Serialize>(
    input: &CertificationInput<S>,
    provider: Option<&crate::provider::EvidenceEnvelope>,
    external: &ExternalRequirements,
    assessment: Option<serde_json::Value>,
    suite_facts: Option<&NativeSuiteFacts<'_>>,
    cargo: Option<&(&RustSuiteExecution, crate::provider::EvidenceEnvelope)>,
) -> Result<CertificationProducts, CertificationError> {
    input.profile.validate()?;
    if !input.applicable_rules.is_empty() && !is_strictly_sorted(&input.applicable_rules) {
        return Err(CertificationError::NonCanonicalApplicableRules);
    }
    let suite_current =
        suite_facts.is_some_and(|facts| facts.certification_source_digest == input.source_digest);

    let profile_identity = ProfileIdentity {
        id: input.profile.id.clone(),
        version: CERTIFICATION_PROFILE_SCHEMA_VERSION,
    };
    let mut nodes = Vec::new();
    let source = EvidenceNode::new(
        "certification_source_snapshot",
        &input.project_id,
        EvidenceResult::Observed,
        Vec::new(),
        "fortress-certification-source",
        CERTIFICATION_SEMANTIC_VERSION,
        EvidenceClass::Observation,
        json!({"certification_source_digest": input.source_digest}),
    )?;
    let source_ref = source.id.clone();
    nodes.push(source);
    let standard = EvidenceNode::new(
        "standard",
        &input.standard.id,
        EvidenceResult::Pass,
        vec![source_ref.clone()],
        "fortress-standard-registry",
        CERTIFICATION_SEMANTIC_VERSION,
        EvidenceClass::Authority,
        json!({"edition": input.standard.edition}),
    )?;
    let standard_ref = standard.id.clone();
    nodes.push(standard);
    let finding_governance_ref = input
        .finding_governance_digest
        .as_ref()
        .map(|digest| {
            EvidenceNode::new(
                "finding_governance_authority",
                &input.project_id,
                EvidenceResult::Asserted,
                vec![source_ref.clone(), standard_ref.clone()],
                "fortress-finding-model",
                CERTIFICATION_SEMANTIC_VERSION,
                EvidenceClass::Authority,
                json!({"authority_digest": digest}),
            )
        })
        .transpose()?;
    let finding_governance_ref = finding_governance_ref.map(|node| {
        let id = node.id.clone();
        nodes.push(node);
        id
    });
    let profile = EvidenceNode::new(
        "certification_profile",
        &input.profile.id,
        EvidenceResult::Pass,
        vec![standard_ref.clone()],
        "fortress-certification",
        CERTIFICATION_SEMANTIC_VERSION,
        EvidenceClass::Authority,
        serde_json::to_value(&input.profile)?,
    )?;
    let profile_ref = profile.id.clone();
    nodes.push(profile);

    let mut artifact_refs = BTreeMap::new();
    let mut semantic_defeater_node_refs = BTreeMap::new();
    let mut obligations = Vec::new();
    for artifact in sorted_artifacts(&input.artifacts)? {
        let mut refs = artifact
            .input_refs
            .iter()
            .filter_map(|kind| artifact_refs.get(kind).cloned())
            .collect::<Vec<_>>();
        refs.push(source_ref.clone());
        let node = EvidenceNode::new(
            format!("semantic_artifact:{}", artifact.kind),
            &artifact.kind,
            if artifact.current {
                EvidenceResult::Pass
            } else {
                EvidenceResult::Observed
            },
            refs,
            "fortress-semantic-artifact",
            CERTIFICATION_SEMANTIC_VERSION,
            artifact.evidence_class,
            json!({
                "artifact_digest": artifact.digest,
                "schema": artifact.schema,
                "current": artifact.current,
                "unsupported": artifact.unsupported,
            }),
        )?;
        artifact_refs.insert(artifact.kind.clone(), node.id.clone());
        nodes.push(node);
        let mut evidence_refs = vec![artifact_refs[&artifact.kind].clone()];
        if !artifact.unsupported.is_empty() {
            let limits = sorted_strings(&artifact.unsupported);
            let defeater = Defeater::new(
                DefeaterKind::AnalyserLimit,
                DefeaterStrength::Limiting,
                "fortress-semantic-artifact",
                CERTIFICATION_SEMANTIC_VERSION,
                DefeaterScope::new(DefeaterScopeKind::Artifact, &artifact.kind)?,
                "DECLARED_UNSUPPORTED_SEMANTICS",
                BTreeMap::from([
                    ("limits".into(), limits.join(",")),
                    ("limits_count".into(), limits.len().to_string()),
                ]),
                vec![artifact.digest.clone()],
                DefeaterRetirementCondition::AnalyserSupportEstablished,
            )?;
            let defeater_node = EvidenceNode::new(
                "defeater",
                defeater.id(),
                EvidenceResult::Observed,
                vec![artifact_refs[&artifact.kind].clone()],
                defeater.producer(),
                defeater.producer_semantic_version(),
                EvidenceClass::Defeater,
                serde_json::to_value(&defeater)?,
            )?;
            evidence_refs.push(defeater_node.id.clone());
            nodes.push(defeater_node);
        }
        obligations.push(CertificationObligation {
            kind: CertificationObligationKind::ArtifactFreshness,
            subject: artifact.kind.clone(),
            required_evidence_classes: vec![artifact.evidence_class],
            evidence_refs,
            status: if artifact.current {
                CertificationStatus::Pass
            } else {
                CertificationStatus::Stale
            },
            reason: if artifact.current {
                "artifact was regenerated from the current certification source".into()
            } else {
                "artifact is cryptographically valid but references prior semantic inputs".into()
            },
        });
    }
    if input.profile.require_current_artifacts {
        for kind in MANDATORY_SEMANTIC_ARTIFACTS {
            if !artifact_refs.contains_key(kind) {
                obligations.push(CertificationObligation {
                    kind: CertificationObligationKind::ArtifactFreshness,
                    subject: kind.into(),
                    required_evidence_classes: vec![EvidenceClass::StaticProof],
                    evidence_refs: Vec::new(),
                    status: CertificationStatus::Missing,
                    reason: "mandatory semantic artifact evidence is absent".into(),
                });
            }
        }
    }

    let assurance_requirements = input.assurance_requirements.iter().collect::<BTreeSet<_>>();
    for requirement in assurance_requirements {
        let satisfied = input
            .available_assurance_evidence
            .contains(requirement.id());
        let evidence_class = profile_evidence_class(requirement.evidence_class());
        let node = EvidenceNode::new(
            "assurance_requirement",
            requirement.id(),
            if satisfied {
                EvidenceResult::Pass
            } else {
                EvidenceResult::Unsupported
            },
            vec![profile_ref.clone(), standard_ref.clone()],
            "fortress-certification",
            CERTIFICATION_SEMANTIC_VERSION,
            evidence_class,
            json!({
                "semantic_scope": requirement.semantic_scope(),
                "required_evidence_class": requirement.evidence_class(),
            }),
        )?;
        obligations.push(CertificationObligation {
            kind: CertificationObligationKind::AssuranceEvidence,
            subject: requirement.id().into(),
            required_evidence_classes: vec![evidence_class],
            evidence_refs: vec![node.id.clone()],
            status: if satisfied {
                CertificationStatus::Pass
            } else {
                CertificationStatus::Missing
            },
            reason: if satisfied {
                "selected assurance requirement has current qualifying evidence".into()
            } else {
                "REQUIRED_EVIDENCE_MISSING: selected assurance requirement has no current qualifying evidence".into()
            },
        });
        nodes.push(node);
    }

    let mut sorted_defeaters = input.defeaters.iter().collect::<Vec<_>>();
    sorted_defeaters.sort_by(|left, right| left.id().cmp(right.id()));
    for pair in sorted_defeaters.windows(2) {
        if pair[0].id() == pair[1].id() {
            return Err(CertificationError::DuplicateDefeater(pair[0].id().into()));
        }
    }
    for defeater in sorted_defeaters {
        let refs =
            defeater_artifact_refs(defeater.kind(), &artifact_refs, &source_ref, &standard_ref);
        let node = EvidenceNode::new(
            "defeater",
            defeater.id(),
            EvidenceResult::Observed,
            refs,
            defeater.producer(),
            defeater.producer_semantic_version(),
            EvidenceClass::Defeater,
            serde_json::to_value(defeater)?,
        )?;
        semantic_defeater_node_refs.insert(defeater.id().to_owned(), node.id.clone());
        nodes.push(node);
    }

    let mut test_refs = BTreeMap::new();
    let (suite_ref, eligible, ignored, passed) = if let Some(suite_facts) = suite_facts {
        let suite_ref = append_native_suite(
            &input.project_id,
            &source_ref,
            &input.suite_execution,
            provider,
            suite_facts,
            &mut nodes,
            &mut test_refs,
        )?;
        let mut passed = suite_facts.passed;
        let mut eligible: BTreeSet<&str> = suite_facts
            .eligible_test_ids
            .iter()
            .map(String::as_str)
            .collect();
        let mut ignored: BTreeSet<&str> = suite_facts
            .ignored_test_ids
            .iter()
            .map(String::as_str)
            .collect();
        let suite_ref = if let Some((execution, envelope)) = cargo {
            if execution
                .eligible_test_ids
                .iter()
                .chain(&execution.ignored_test_ids)
                .any(|id| eligible.contains(id.as_str()) || ignored.contains(id.as_str()))
            {
                return Err(CertificationError::ContradictoryTestEligibility);
            }
            eligible.extend(execution.eligible_test_ids.iter().map(String::as_str));
            ignored.extend(execution.ignored_test_ids.iter().map(String::as_str));
            let rust_ref = append_native_suite(
                &input.project_id,
                &source_ref,
                *execution,
                Some(envelope),
                &NativeSuiteFacts::from_rust(execution),
                &mut nodes,
                &mut test_refs,
            )?;
            passed &= execution.passed;
            let collection = EvidenceNode::new(
                "native_suite_collection",
                &input.project_id,
                if passed {
                    EvidenceResult::Pass
                } else {
                    EvidenceResult::Fail
                },
                vec![suite_ref, rust_ref],
                "fortress-certification",
                CERTIFICATION_SEMANTIC_VERSION,
                EvidenceClass::Aggregate,
                json!({"certification_source_digest":input.source_digest}),
            )?;
            let id = collection.id.clone();
            nodes.push(collection);
            id
        } else {
            suite_ref
        };
        (Some(suite_ref), eligible, ignored, passed)
    } else {
        (None, BTreeSet::new(), BTreeSet::new(), false)
    };
    let content_ref = if let Some(assessment) = assessment {
        if !crate::standard::supports_content(&input.standard.edition) {
            return Err(CertificationError::InvalidSuiteExecution);
        }
        let content = EvidenceNode::new(
            "governed_content",
            &input.project_id,
            EvidenceResult::Observed,
            vec![source_ref.clone(), standard_ref.clone()],
            "fortress-governed-content",
            crate::standard::CONTENT_EVALUATOR_VERSION,
            EvidenceClass::Observation,
            json!({"certification_source_digest":input.source_digest,
                "standard_edition":input.standard.edition,"assessment":assessment}),
        )?;
        let reference = content.id.clone();
        nodes.push(content);
        Some(reference)
    } else {
        None
    };

    let expected_rules = input
        .applicable_rules
        .iter()
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    let supplied_rules = input
        .rules
        .iter()
        .map(|rule| rule.rule_id.as_str())
        .collect::<BTreeSet<_>>();
    if let Some(unexpected) = supplied_rules.difference(&expected_rules).next() {
        return Err(CertificationError::UnexpectedRuleEvidence(
            (*unexpected).into(),
        ));
    }
    for rule in sorted_rules(&input.rules)? {
        let mut refs = artifact_refs.values().cloned().collect::<Vec<_>>();
        refs.push(standard_ref.clone());
        if rule.rule_id == "REPO-MODULE-001" {
            refs.extend(content_ref.iter().cloned());
        }
        if rule.rule_id == crate::semantic_conformance::ARCH_SEMANTIC_RULE_ID {
            refs.extend(semantic_defeater_node_refs.values().cloned());
        }
        if let Some(reference) = &finding_governance_ref {
            refs.push(reference.clone());
        }
        let node = EvidenceNode::new(
            "standard_rule_evaluation",
            &rule.rule_id,
            rule.result,
            refs,
            "fortress-snapshot-rule-engine",
            CERTIFICATION_SEMANTIC_VERSION,
            EvidenceClass::StaticProof,
            json!({
                "standard_edition": input.standard.edition,
                "finding_fingerprints": rule.finding_fingerprints,
                "finding_governance": rule.finding_governance,
                "current": rule.current,
            }),
        )?;
        let status = match (rule.current, rule.result) {
            (_, EvidenceResult::Invalid) => CertificationStatus::Invalid,
            (false, _) => CertificationStatus::Stale,
            (true, EvidenceResult::Pass) => CertificationStatus::Pass,
            (true, EvidenceResult::Fail) => CertificationStatus::Fail,
            (true, EvidenceResult::Unsupported) => CertificationStatus::Missing,
            (true, EvidenceResult::Observed | EvidenceResult::Asserted) => {
                CertificationStatus::Invalid
            }
        };
        obligations.push(CertificationObligation {
            kind: CertificationObligationKind::StandardRule,
            subject: rule.rule_id.clone(),
            required_evidence_classes: vec![EvidenceClass::StaticProof],
            evidence_refs: vec![node.id.clone()],
            status,
            reason: match status {
                CertificationStatus::Pass => "applicable rule has current PASS proof".into(),
                CertificationStatus::Fail => {
                    "current rule evidence contains one or more findings".into()
                }
                CertificationStatus::Missing => {
                    "mandatory applicable rule remains unsupported".into()
                }
                CertificationStatus::Invalid => "rule evidence is invalid".into(),
                CertificationStatus::Stale => "rule evidence is stale".into(),
            },
        });
        nodes.push(node);
    }
    for missing_rule in expected_rules.difference(&supplied_rules) {
        obligations.push(CertificationObligation {
            kind: CertificationObligationKind::StandardRule,
            subject: (*missing_rule).into(),
            required_evidence_classes: vec![EvidenceClass::StaticProof],
            evidence_refs: Vec::new(),
            status: CertificationStatus::Missing,
            reason: "applicable Standard rule has no current evaluation evidence".into(),
        });
    }

    for requirement in sorted_requirements(&input.requirements)? {
        let mut refs = Vec::new();
        let mut missing = Vec::new();
        let mut ignored_tests = Vec::new();
        for test in &requirement.test_ids {
            if ignored.contains(test.as_str()) {
                ignored_tests.push(test.clone());
            } else if eligible.contains(test.as_str()) {
                if let Some(reference) = test_refs.get(test) {
                    refs.push(reference.clone());
                } else {
                    missing.push(test.clone());
                }
            } else {
                missing.push(test.clone());
            }
        }
        let external_result = external.get(&requirement.requirement_id).map(|entry| {
            if let Some(node) = entry {
                refs.push(node.id.clone());
                nodes.push(node.clone());
                node.result
            } else {
                EvidenceResult::Unsupported
            }
        });
        let status = if external_result == Some(EvidenceResult::Invalid) {
            CertificationStatus::Invalid
        } else if !suite_current {
            CertificationStatus::Stale
        } else if !passed || external_result == Some(EvidenceResult::Fail) {
            CertificationStatus::Fail
        } else if !suite_facts.is_some_and(|facts| facts.canonical_unfiltered)
            || requirement.test_ids.is_empty()
            || external_result == Some(EvidenceResult::Unsupported)
            || !missing.is_empty()
            || !ignored_tests.is_empty()
        {
            CertificationStatus::Missing
        } else {
            CertificationStatus::Pass
        };
        obligations.push(CertificationObligation {
            kind: CertificationObligationKind::FeatureRequirement,
            subject: requirement.requirement_id.clone(),
            required_evidence_classes: vec![EvidenceClass::ExecutedTest],
            evidence_refs: refs,
            status,
            reason: match status {
                CertificationStatus::Pass if external_result.is_some() => "the canonical suite covers every required test and the external execution obligation is satisfied".into(),
                CertificationStatus::Fail if passed => "required external execution failed".into(),
                CertificationStatus::Invalid => "external verification assessment is invalid".into(),
                CertificationStatus::Pass => "every declared required test is eligible and covered by the successful canonical suite".into(),
                CertificationStatus::Fail => "the canonical required test suite failed".into(),
                CertificationStatus::Missing if suite_facts.is_some_and(|facts|facts.go_execution.is_none()) && matches!(external.get(&requirement.requirement_id),Some(None)) => "this Rust-only qualification port lacks the required external native verification support".into(),
                CertificationStatus::Missing if external_result == Some(EvidenceResult::Unsupported) => "required external native execution evidence is unavailable or insufficient".into(),
                CertificationStatus::Missing if requirement.test_ids.is_empty() => "required declared test inventory is empty".into(),
                _ => format!("missing tests: {}; ignored tests: {}", missing.join(","), ignored_tests.join(",")),
            },
        });
    }

    for realization in sorted_realizations(&input.behavioral_realizations)? {
        obligations.push(CertificationObligation {
            kind: CertificationObligationKind::BehavioralRealization,
            subject: realization.feature.clone(),
            required_evidence_classes: vec![EvidenceClass::StaticProof],
            evidence_refs: artifact_refs
                .get("realized_bfg")
                .cloned()
                .into_iter()
                .collect(),
            status: if realization.coherent {
                CertificationStatus::Pass
            } else {
                CertificationStatus::Fail
            },
            reason: if realization.coherent {
                "opted-in Feature has coherent current behavioral realization".into()
            } else {
                "current semantic proof contradicts opted-in behavioral realization".into()
            },
        });
    }

    let bindings = validate_bindings(&input.generated_verification, &input.verification_bindings)?;
    for generated in sorted_generated(&input.generated_verification)? {
        let binding = bindings.get(generated.id.as_str());
        let mut refs = Vec::new();
        let mut missing = Vec::new();
        if let Some(binding) = binding {
            for test in &binding.tests {
                if let Some(reference) = test_refs.get(test) {
                    refs.push(reference.clone());
                } else {
                    missing.push(test.clone());
                }
            }
        }
        let status =
            if !suite_current && binding.is_some() && missing.is_empty() && !refs.is_empty() {
                CertificationStatus::Stale
            } else if !passed {
                CertificationStatus::Fail
            } else if binding.is_none() || !missing.is_empty() || refs.is_empty() {
                CertificationStatus::Missing
            } else {
                CertificationStatus::Pass
            };
        let evidence_refs = if matches!(
            status,
            CertificationStatus::Pass | CertificationStatus::Stale
        ) {
            let scenario = EvidenceNode::new(
                match generated.kind {
                    GeneratedVerificationKind::Behavioral => "behavioral_verification_execution",
                    GeneratedVerificationKind::Environmental => "environmental_scenario_execution",
                },
                &generated.id,
                if status == CertificationStatus::Pass {
                    EvidenceResult::Pass
                } else {
                    EvidenceResult::Observed
                },
                refs,
                "fortress-certification",
                CERTIFICATION_SEMANTIC_VERSION,
                EvidenceClass::ExecutedScenario,
                json!({"testing_module": generated.testing_module, "targets": generated.targets}),
            )?;
            let reference = scenario.id.clone();
            nodes.push(scenario);
            vec![reference]
        } else {
            refs
        };
        obligations.push(CertificationObligation {
            kind: match generated.kind {
                GeneratedVerificationKind::Behavioral => {
                    CertificationObligationKind::BehavioralVerification
                }
                GeneratedVerificationKind::Environmental => {
                    CertificationObligationKind::EnvironmentalVerification
                }
            },
            subject: generated.id.clone(),
            required_evidence_classes: vec![EvidenceClass::ExecutedScenario],
            evidence_refs,
            status,
            reason: match status {
                CertificationStatus::Pass => {
                    "distributed verification binding is covered by current executed tests".into()
                }
                CertificationStatus::Fail => {
                    "the canonical suite supporting the generated scenario failed".into()
                }
                CertificationStatus::Stale => {
                    "bound execution evidence refers to a prior certification subject".into()
                }
                _ if binding.is_none() => "no distributed verification binding exists".into(),
                _ => format!(
                    "bound tests lack current execution evidence: {}",
                    missing.join(",")
                ),
            },
        });
    }

    let mut trusted_refs = Vec::new();
    let mut trusted_subjects = Vec::new();
    for assertion in sorted_assertions(&input.trusted_assertions)? {
        let node = EvidenceNode::new(
            &assertion.kind,
            &assertion.subject,
            EvidenceResult::Asserted,
            vec![source_ref.clone()],
            "fortress-distributed-authority",
            CERTIFICATION_SEMANTIC_VERSION,
            EvidenceClass::TrustedAssertion,
            json!({"provenance": assertion.provenance}),
        )?;
        trusted_refs.push(node.id.clone());
        trusted_subjects.push(assertion.subject.clone());
        nodes.push(node);
    }

    let mut obligation_defeater_refs = BTreeMap::new();
    for obligation in &obligations {
        if !matches!(
            obligation.status,
            CertificationStatus::Missing
                | CertificationStatus::Stale
                | CertificationStatus::Invalid
        ) {
            continue;
        }
        let subject = format!("{:?}:{}", obligation.kind, obligation.subject).to_ascii_lowercase();
        let reason = match obligation.status {
            CertificationStatus::Missing => "MISSING_INPUT",
            CertificationStatus::Stale => "STALE_INPUT",
            CertificationStatus::Invalid => "INVALID_INPUT",
            CertificationStatus::Pass | CertificationStatus::Fail => unreachable!(),
        };
        let mut semantic_inputs = obligation.evidence_refs.clone();
        semantic_inputs.push(input.source_digest.clone());
        let defeater = Defeater::new(
            DefeaterKind::StaleInput,
            DefeaterStrength::Defeating,
            "fortress-certification",
            CERTIFICATION_SEMANTIC_VERSION,
            DefeaterScope::new(DefeaterScopeKind::Obligation, &subject)?,
            reason,
            BTreeMap::from([
                ("obligation_kind".into(), format!("{:?}", obligation.kind)),
                ("status".into(), format!("{:?}", obligation.status)),
                ("subject".into(), obligation.subject.clone()),
            ]),
            semantic_inputs,
            DefeaterRetirementCondition::InputCurrent,
        )?;
        let mut refs = obligation.evidence_refs.clone();
        refs.push(source_ref.clone());
        let node = EvidenceNode::new(
            "defeater",
            defeater.id(),
            EvidenceResult::Observed,
            refs,
            defeater.producer(),
            defeater.producer_semantic_version(),
            EvidenceClass::Defeater,
            serde_json::to_value(&defeater)?,
        )?;
        obligation_defeater_refs.insert(
            (obligation.kind, obligation.subject.clone()),
            node.id.clone(),
        );
        nodes.push(node);
    }

    obligations.sort_by(|left, right| {
        (left.kind, left.subject.as_str()).cmp(&(right.kind, right.subject.as_str()))
    });
    let mut root_obligations = Vec::new();
    for obligation in &obligations {
        let mut inputs = obligation.evidence_refs.clone();
        if let Some(reference) =
            obligation_defeater_refs.get(&(obligation.kind, obligation.subject.clone()))
        {
            inputs.push(reference.clone());
        }
        inputs.push(profile_ref.clone());
        let node = EvidenceNode::new(
            format!("certification_obligation:{:?}", obligation.kind).to_ascii_lowercase(),
            &obligation.subject,
            match obligation.status {
                CertificationStatus::Pass => EvidenceResult::Pass,
                CertificationStatus::Fail => EvidenceResult::Fail,
                CertificationStatus::Invalid => EvidenceResult::Invalid,
                CertificationStatus::Missing | CertificationStatus::Stale => {
                    EvidenceResult::Unsupported
                }
            },
            inputs,
            "fortress-certification",
            CERTIFICATION_SEMANTIC_VERSION,
            EvidenceClass::Aggregate,
            serde_json::to_value(obligation)?,
        )?;
        root_obligations.push(node.id.clone());
        nodes.push(node);
    }
    let aggregate_status =
        CertificationStatus::aggregate(obligations.iter().map(|value| value.status));
    let mut root_inputs = root_obligations.clone();
    if cargo.is_some() {
        root_inputs.extend(suite_ref.iter().cloned());
    }
    root_inputs.extend(trusted_refs.iter().cloned());
    let mut root_payload = json!({
        "certification_source_digest": input.source_digest,
        "profile": input.profile.id,
        "standard": {"id": input.standard.id, "edition": input.standard.edition},
        "semantic_artifacts": artifact_refs,
        "trusted_assertion_dependencies": trusted_refs,
    });
    if let Some(reference) = suite_ref {
        root_payload["test_execution_digest"] = json!(reference);
    }
    if let Some(reference) = content_ref {
        root_payload["governed_content_digest"] = json!(reference);
        root_inputs.push(reference);
    }
    let root = EvidenceNode::new(
        "certification_root",
        &input.project_id,
        match aggregate_status {
            CertificationStatus::Pass => EvidenceResult::Pass,
            CertificationStatus::Fail => EvidenceResult::Fail,
            CertificationStatus::Invalid => EvidenceResult::Invalid,
            CertificationStatus::Missing | CertificationStatus::Stale => {
                EvidenceResult::Unsupported
            }
        },
        root_inputs,
        "fortress-certification",
        CERTIFICATION_SEMANTIC_VERSION,
        EvidenceClass::Aggregate,
        root_payload,
    )?;
    let certification_digest = root.id.clone();
    nodes.push(root);
    root_obligations.push(certification_digest.clone());
    let graph = EvidenceGraph::new(
        &input.source_digest,
        input.standard.clone(),
        profile_identity.clone(),
        nodes,
        root_obligations,
        vec![
            "Certification consumes upstream semantic conclusions without redefining them.".into(),
        ],
    )?;
    let graph_digest = digest_bytes(graph.to_json_pretty()?.as_bytes());
    let summary = summarize_obligations(&obligations, trusted_subjects.len());
    let certification = CertificationResult {
        schema: "urn:fortress:schema:v1:certification-result".into(),
        schema_version: CERTIFICATION_SCHEMA_VERSION,
        profile: profile_identity,
        subject: input.source_digest.clone(),
        status: aggregate_status,
        certification_digest,
        evidence_graph_digest: graph_digest,
        obligations: obligations.clone(),
        summary,
        trusted_assertion_dependencies: trusted_subjects,
    };
    let mut verified_bfg = build_verified_bfg(input, &obligations, &test_refs);
    verified_bfg
        .certification_digest
        .clone_from(&certification.certification_digest);
    Ok(CertificationProducts {
        evidence_graph: graph,
        certification,
        verified_bfg,
    })
}

const fn profile_evidence_class(value: RequiredEvidenceClass) -> EvidenceClass {
    match value {
        RequiredEvidenceClass::StaticProof => EvidenceClass::StaticProof,
        RequiredEvidenceClass::ExecutedTest => EvidenceClass::ExecutedTest,
        RequiredEvidenceClass::ExecutedScenario => EvidenceClass::ExecutedScenario,
        RequiredEvidenceClass::Authority => EvidenceClass::Authority,
    }
}

/// Evidence-aware behavioral verification state.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum VerifiedBehavioralState {
    /// Intended behavior has no supported realization.
    Unrealized,
    /// Static semantic realization exists without bound execution evidence.
    RealizedStatic,
    /// Static proof verifies the meaningful element.
    VerifiedStatic,
    /// Bound executed evidence exists without a complete static proof.
    VerifiedExecuted,
    /// Both evidence classes support the element.
    VerifiedStaticAndExecuted,
    /// Required evidence is absent.
    MissingEvidence,
    /// Existing evidence references prior inputs.
    StaleEvidence,
    /// Current proof contradicts intent.
    Contradicted,
}

impl VerifiedBehavioralState {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Unrealized => "UNREALIZED",
            Self::RealizedStatic => "REALIZED_STATIC",
            Self::VerifiedStatic => "VERIFIED_STATIC",
            Self::VerifiedExecuted => "VERIFIED_EXECUTED",
            Self::VerifiedStaticAndExecuted => "VERIFIED_STATIC_AND_EXECUTED",
            Self::MissingEvidence => "MISSING_EVIDENCE",
            Self::StaleEvidence => "STALE_EVIDENCE",
            Self::Contradicted => "CONTRADICTED",
        }
    }
}

/// One verified meaningful checkpoint or edge.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct VerifiedBehavioralElement {
    /// Checkpoint identity or `source->target` edge identity.
    pub id: String,
    /// Authored Intended BFG presence.
    pub intended: bool,
    /// Supported Realized BFG presence.
    pub realized: bool,
    /// Evidence-aware state.
    pub verification: VerifiedBehavioralState,
    /// Static and executed evidence remain individually identifiable.
    pub evidence_refs: Vec<String>,
}

/// Per-Feature Verified BFG projection.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct VerifiedFeatureFlow {
    /// Feature identity.
    pub feature: String,
    /// Feature Requirement evidence refs, not falsely attributed to edges.
    pub feature_requirement_evidence: Vec<String>,
    /// Meaningful checkpoint states.
    pub checkpoints: Vec<VerifiedBehavioralElement>,
    /// Meaningful edge states.
    pub edges: Vec<VerifiedBehavioralElement>,
}

/// Canonical Verified BFG v1.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct VerifiedBehavioralFlowGraph {
    #[serde(rename = "$schema")]
    schema: String,
    schema_version: u16,
    project_id: String,
    certification_source_digest: String,
    certification_digest: String,
    view: String,
    features: Vec<VerifiedFeatureFlow>,
    summary: BTreeMap<String, usize>,
    provenance: Vec<String>,
}

impl VerifiedBehavioralFlowGraph {
    /// Returns per-Feature intended/realized/verified projections.
    #[must_use]
    pub fn features(&self) -> &[VerifiedFeatureFlow] {
        &self.features
    }
    /// Returns state counts.
    #[must_use]
    pub const fn summary(&self) -> &BTreeMap<String, usize> {
        &self.summary
    }
    /// Serializes canonical pretty JSON with one trailing newline.
    ///
    /// # Errors
    ///
    /// Returns a JSON serialization error.
    pub fn to_json_pretty(&self) -> Result<String, serde_json::Error> {
        canonical_pretty(self)
    }
}

#[allow(clippy::too_many_lines)]
fn build_verified_bfg<S>(
    input: &CertificationInput<S>,
    obligations: &[CertificationObligation],
    test_refs: &BTreeMap<String, String>,
) -> VerifiedBehavioralFlowGraph {
    let mut features = Vec::new();
    let generated_by_target = input.generated_verification.iter().fold(
        BTreeMap::<&str, Vec<&GeneratedVerificationInput>>::new(),
        |mut index, obligation| {
            for target in &obligation.targets {
                index.entry(target).or_default().push(obligation);
            }
            index
        },
    );
    let bindings: BTreeMap<&str, &VerificationBinding> = input
        .verification_bindings
        .iter()
        .map(|binding| (binding.obligation.as_str(), binding))
        .collect();
    let verification_status = obligations
        .iter()
        .filter(|obligation| {
            matches!(
                obligation.kind,
                CertificationObligationKind::BehavioralVerification
                    | CertificationObligationKind::EnvironmentalVerification
            )
        })
        .map(|obligation| (obligation.subject.as_str(), obligation.status))
        .collect::<BTreeMap<_, _>>();
    let opted_features = input
        .behavioral_realizations
        .iter()
        .map(|realization| realization.feature.as_str())
        .collect::<BTreeSet<_>>();
    for projection in &input.behavioral_projection {
        let opted_in = opted_features.contains(projection.feature.as_str());
        let realized_checkpoints: BTreeSet<&str> = projection
            .realized_checkpoints
            .iter()
            .map(String::as_str)
            .collect();
        let realized_edges: BTreeSet<String> = projection
            .realized_edges
            .iter()
            .map(|(a, b)| format!("{a}->{b}"))
            .collect();
        let mut checkpoints = projection
            .checkpoints
            .iter()
            .map(|id| {
                verified_element(
                    id,
                    true,
                    realized_checkpoints.contains(id.as_str()),
                    projection.contradicted,
                    generated_by_target.get(id.as_str()),
                    &bindings,
                    test_refs,
                    &verification_status,
                    opted_in,
                )
            })
            .collect::<Vec<_>>();
        let mut edges = projection
            .intended_edges
            .iter()
            .map(|(source, target)| {
                let id = format!("{source}->{target}");
                verified_element(
                    &id,
                    true,
                    realized_edges.contains(&id),
                    projection.contradicted,
                    generated_by_target.get(id.as_str()),
                    &bindings,
                    test_refs,
                    &verification_status,
                    opted_in,
                )
            })
            .collect::<Vec<_>>();
        checkpoints.sort_by(|left, right| left.id.cmp(&right.id));
        edges.sort_by(|left, right| left.id.cmp(&right.id));
        let feature_requirements = input
            .requirements
            .iter()
            .filter(|requirement| requirement.feature_id == projection.feature)
            .map(|requirement| requirement.requirement_id.as_str())
            .collect::<BTreeSet<_>>();
        let mut feature_requirement_evidence = obligations
            .iter()
            .filter(|obligation| {
                obligation.kind == CertificationObligationKind::FeatureRequirement
                    && feature_requirements.contains(obligation.subject.as_str())
            })
            .flat_map(|obligation| obligation.evidence_refs.iter().cloned())
            .collect::<Vec<_>>();
        feature_requirement_evidence.sort();
        feature_requirement_evidence.dedup();
        features.push(VerifiedFeatureFlow {
            feature: projection.feature.clone(),
            feature_requirement_evidence,
            checkpoints,
            edges,
        });
    }
    features.sort_by(|left, right| left.feature.cmp(&right.feature));
    let mut summary = BTreeMap::new();
    for element in features
        .iter()
        .flat_map(|feature| feature.checkpoints.iter().chain(feature.edges.iter()))
    {
        *summary
            .entry(element.verification.as_str().into())
            .or_insert(0) += 1;
    }
    VerifiedBehavioralFlowGraph {
        schema: "urn:fortress:schema:v1:verified-behavioral-flow-graph".into(),
        schema_version: VERIFIED_BFG_SCHEMA_VERSION,
        project_id: input.project_id.clone(),
        certification_source_digest: input.source_digest.clone(),
        certification_digest: String::new(),
        view: "verified".into(),
        features,
        summary,
        provenance: vec![
            "Intended, realized, and verification dimensions remain separate.".into(),
            "Feature Requirement tests are not attributed to exact edges without a verification binding.".into(),
        ],
    }
}

#[allow(clippy::fn_params_excessive_bools, clippy::too_many_arguments)]
fn verified_element(
    id: &str,
    intended: bool,
    realized: bool,
    contradicted: bool,
    generated: Option<&Vec<&GeneratedVerificationInput>>,
    bindings: &BTreeMap<&str, &VerificationBinding>,
    test_refs: &BTreeMap<String, String>,
    verification_status: &BTreeMap<&str, CertificationStatus>,
    opted_in: bool,
) -> VerifiedBehavioralElement {
    let mut refs = Vec::new();
    let mut executed = false;
    let mut stale = false;
    if let Some(generated) = generated {
        for obligation in generated {
            match verification_status.get(obligation.id.as_str()) {
                Some(CertificationStatus::Pass) => (),
                Some(CertificationStatus::Stale) => stale = true,
                _ => continue,
            }
            if let Some(binding) = bindings.get(obligation.id.as_str()) {
                for test in &binding.tests {
                    if let Some(reference) = test_refs.get(test) {
                        refs.push(reference.clone());
                        executed = true;
                    }
                }
            }
        }
    }
    refs.sort();
    refs.dedup();
    let verification = if contradicted {
        VerifiedBehavioralState::Contradicted
    } else if stale {
        VerifiedBehavioralState::StaleEvidence
    } else if realized && executed {
        VerifiedBehavioralState::VerifiedStaticAndExecuted
    } else if realized {
        VerifiedBehavioralState::RealizedStatic
    } else if executed {
        VerifiedBehavioralState::VerifiedExecuted
    } else if intended && opted_in {
        VerifiedBehavioralState::MissingEvidence
    } else {
        VerifiedBehavioralState::Unrealized
    };
    VerifiedBehavioralElement {
        id: id.into(),
        intended,
        realized,
        verification,
        evidence_refs: refs,
    }
}

/// Computes the canonical certification-source digest from observed bytes.
///
/// Paths must be canonical repository-relative spellings. The caller supplies
/// the already-partitioned authoritative source set; Certification does not
/// rediscover filesystem storage roles.
#[must_use]
pub fn certification_source_digest(files: &BTreeMap<String, Vec<u8>>) -> String {
    let mut hasher = Sha256::new();
    for (path, bytes) in files {
        hasher.update(u64::try_from(path.len()).unwrap_or(u64::MAX).to_be_bytes());
        hasher.update(path.as_bytes());
        hasher.update(u64::try_from(bytes.len()).unwrap_or(u64::MAX).to_be_bytes());
        hasher.update(bytes);
    }
    format!("sha256:{:x}", hasher.finalize())
}

/// Computes a deterministic test-inventory digest.
#[must_use]
pub fn test_inventory_digest(eligible: &[String], ignored: &[String]) -> String {
    digest_bytes(
        serde_json::to_vec(&json!({"eligible": eligible, "ignored": ignored}))
            .unwrap_or_default()
            .as_slice(),
    )
}

fn validate_acyclic(nodes: &[EvidenceNode]) -> Result<(), CertificationError> {
    let by_id: BTreeMap<&str, &EvidenceNode> = nodes.iter().map(|node| (node.id(), node)).collect();
    let mut temporary = BTreeSet::new();
    let mut permanent = BTreeSet::new();
    for id in by_id.keys().copied() {
        if permanent.contains(id) {
            continue;
        }
        temporary.insert(id);
        let mut stack = vec![(id, 0usize)];
        while let Some((current, next)) = stack.last_mut() {
            let current = *current;
            if let Some(child) = by_id.get(current).and_then(|node| node.inputs.get(*next)) {
                *next += 1;
                let child = child.as_str();
                if permanent.contains(child) {
                    continue;
                }
                if !temporary.insert(child) {
                    return Err(CertificationError::Cycle(child.into()));
                }
                stack.push((child, 0));
            } else {
                temporary.remove(current);
                permanent.insert(current);
                stack.pop();
            }
        }
    }
    Ok(())
}

fn validate_bindings<'a>(
    obligations: &'a [GeneratedVerificationInput],
    bindings: &'a [VerificationBinding],
) -> Result<BTreeMap<&'a str, &'a VerificationBinding>, CertificationError> {
    let by_obligation: BTreeMap<&str, &GeneratedVerificationInput> = obligations
        .iter()
        .map(|value| (value.id.as_str(), value))
        .collect();
    let mut result = BTreeMap::new();
    for binding in bindings {
        let Some(obligation) = by_obligation.get(binding.obligation.as_str()) else {
            return Err(CertificationError::UnknownVerificationObligation(
                binding.obligation.clone(),
            ));
        };
        if binding.testing_module != obligation.testing_module {
            return Err(CertificationError::ForeignVerificationBinding {
                obligation: binding.obligation.clone(),
                expected: obligation.testing_module.clone(),
                actual: binding.testing_module.clone(),
            });
        }
        if binding.tests.is_empty() || !is_strictly_sorted(&binding.tests) {
            return Err(CertificationError::InvalidVerificationBinding(
                binding.obligation.clone(),
            ));
        }
        if result
            .insert(binding.obligation.as_str(), binding)
            .is_some()
        {
            return Err(CertificationError::DuplicateVerificationBinding(
                binding.obligation.clone(),
            ));
        }
    }
    Ok(result)
}

fn sorted_artifacts(
    values: &[ArtifactEvidenceInput],
) -> Result<Vec<&ArtifactEvidenceInput>, CertificationError> {
    sorted_unique(
        values,
        |value| value.kind.as_str(),
        CertificationError::DuplicateArtifact,
    )
}

fn defeater_artifact_refs(
    kind: DefeaterKind,
    artifact_refs: &BTreeMap<String, String>,
    source_ref: &str,
    standard_ref: &str,
) -> Vec<String> {
    let kinds: &[&str] = match kind {
        DefeaterKind::NoSemanticCoverage | DefeaterKind::PartialSemanticCoverage => &["psm"],
        DefeaterKind::UnresolvedCallPath
        | DefeaterKind::UnsupportedConstruct
        | DefeaterKind::AnalyserLimit => &["psm", "state_effect"],
        DefeaterKind::UnclassifiedOperation | DefeaterKind::EvidenceProvenanceDoubt => {
            &["psm", "state_effect"]
        }
        DefeaterKind::StaleInput | DefeaterKind::AuthoritySuperseded => &[],
    };
    let mut refs = kinds
        .iter()
        .filter_map(|kind| artifact_refs.get(*kind).cloned())
        .collect::<Vec<_>>();
    if matches!(kind, DefeaterKind::AuthoritySuperseded) {
        refs.push(standard_ref.into());
    }
    if refs.is_empty() {
        refs.push(source_ref.into());
    }
    refs
}

fn sorted_strings(values: &[String]) -> Vec<String> {
    let mut sorted = values.to_vec();
    sorted.sort();
    sorted.dedup();
    sorted
}

fn sorted_rules(
    values: &[RuleEvidenceInput],
) -> Result<Vec<&RuleEvidenceInput>, CertificationError> {
    sorted_unique(
        values,
        |value| value.rule_id.as_str(),
        CertificationError::DuplicateRuleEvidence,
    )
}
fn sorted_requirements(
    values: &[RequirementEvidenceInput],
) -> Result<Vec<&RequirementEvidenceInput>, CertificationError> {
    sorted_unique(
        values,
        |value| value.requirement_id.as_str(),
        CertificationError::DuplicateRequirement,
    )
}
fn sorted_realizations(
    values: &[BehavioralRealizationEvidenceInput],
) -> Result<Vec<&BehavioralRealizationEvidenceInput>, CertificationError> {
    sorted_unique(
        values,
        |value| value.feature.as_str(),
        CertificationError::DuplicateBehavioralRealization,
    )
}
fn sorted_generated(
    values: &[GeneratedVerificationInput],
) -> Result<Vec<&GeneratedVerificationInput>, CertificationError> {
    sorted_unique(
        values,
        |value| value.id.as_str(),
        CertificationError::DuplicateGeneratedVerification,
    )
}
fn sorted_assertions(
    values: &[TrustedAssertionInput],
) -> Result<Vec<&TrustedAssertionInput>, CertificationError> {
    sorted_unique(
        values,
        |value| value.subject.as_str(),
        CertificationError::DuplicateTrustedAssertion,
    )
}

fn sorted_unique<T, F, E>(values: &[T], key: F, error: E) -> Result<Vec<&T>, CertificationError>
where
    F: Fn(&T) -> &str,
    E: Fn(String) -> CertificationError,
{
    let mut sorted: Vec<&T> = values.iter().collect();
    sorted.sort_by(|left, right| key(left).cmp(key(right)));
    if let Some(pair) = sorted.windows(2).find(|pair| key(pair[0]) == key(pair[1])) {
        return Err(error(key(pair[0]).into()));
    }
    Ok(sorted)
}

fn summarize_obligations(
    obligations: &[CertificationObligation],
    trusted: usize,
) -> CertificationSummary {
    let mut value = CertificationSummary {
        obligations: obligations.len(),
        trusted_assertions: trusted,
        ..CertificationSummary::default()
    };
    for obligation in obligations {
        match obligation.status {
            CertificationStatus::Pass => value.pass += 1,
            CertificationStatus::Fail => value.fail += 1,
            CertificationStatus::Missing => value.missing += 1,
            CertificationStatus::Stale => value.stale += 1,
            CertificationStatus::Invalid => value.invalid += 1,
        }
    }
    value
}

fn is_strictly_sorted(values: &[String]) -> bool {
    values.windows(2).all(|pair| pair[0] < pair[1])
}

fn digest_json(value: &impl Serialize) -> Result<String, CertificationError> {
    Ok(digest_bytes(&serde_json::to_vec(value)?))
}

fn digest_bytes(bytes: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(bytes))
}

fn canonical_pretty(value: &impl Serialize) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(value).map(|mut rendered| {
        rendered.push('\n');
        rendered
    })
}

/// Certification construction or validation error.
#[derive(Debug)]
pub enum CertificationError {
    /// Common provider reporting differs from actual controlled Cargo inputs.
    Provider(crate::provider::ProviderError),
    /// JSON serialization failed.
    Json(serde_json::Error),
    /// Canonical defeater construction failed.
    Defeater(DefeaterError),
    /// A required node field was empty.
    EmptyNodeField,
    /// Graph schema version is unsupported.
    InvalidSchemaVersion(u16),
    /// Node array is not ordered by content identity.
    NonCanonicalNodeOrdering,
    /// Input references are not strictly sorted.
    NonCanonicalInputOrdering(String),
    /// A node digest does not match its canonical body.
    NodeDigestMismatch(String),
    /// Duplicate content identity appears.
    DuplicateNode(String),
    /// Two different nodes claim one semantic kind/subject identity.
    ConflictingSemanticNode {
        /// Evidence kind.
        kind: String,
        /// Semantic subject.
        subject: String,
    },
    /// An input reference is missing.
    MissingInput {
        /// Referencing node identity.
        node: String,
        /// Missing input identity.
        input: String,
    },
    /// A root obligation reference is missing.
    MissingRoot(String),
    /// Graph contains a dependency cycle.
    Cycle(String),
    /// Certification profile is malformed.
    InvalidProfile,
    /// Canonical full profile was weakened.
    WeakenedFullProfile,
    /// Suite execution semantics are malformed.
    InvalidSuiteExecution,
    /// Test inventory is not canonical.
    NonCanonicalTestInventory,
    /// Test appears as both enabled and ignored.
    ContradictoryTestEligibility,
    /// Test inventory digest does not bind its normalized eligibility lists.
    TestInventoryDigestMismatch,
    /// Suite evidence binds a different source subject.
    SuiteSubjectMismatch,
    /// Duplicate artifact evidence.
    DuplicateArtifact(String),
    /// Duplicate canonical defeater evidence.
    DuplicateDefeater(String),
    /// Duplicate rule evidence.
    DuplicateRuleEvidence(String),
    /// Applicable rule inventory is not strictly sorted.
    NonCanonicalApplicableRules,
    /// Rule evidence claims a rule outside the applicable inventory.
    UnexpectedRuleEvidence(String),
    /// Duplicate Requirement evidence.
    DuplicateRequirement(String),
    /// Duplicate behavioral realization evidence.
    DuplicateBehavioralRealization(String),
    /// Duplicate generated obligation.
    DuplicateGeneratedVerification(String),
    /// Duplicate trusted assertion.
    DuplicateTrustedAssertion(String),
    /// Binding references an absent current obligation.
    UnknownVerificationObligation(String),
    /// Binding is owned by the wrong Testing Module.
    ForeignVerificationBinding {
        /// Bound obligation identity.
        obligation: String,
        /// Required canonical Testing Module.
        expected: String,
        /// Actual binding-owning Module.
        actual: String,
    },
    /// Binding has no tests or noncanonical tests.
    InvalidVerificationBinding(String),
    /// More than one binding targets an obligation.
    DuplicateVerificationBinding(String),
}

impl Display for CertificationError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Provider(error) => write!(formatter, "provider reporting failed: {error}"),
            Self::Json(error) => write!(formatter, "certification JSON failed: {error}"),
            Self::Defeater(error) => write!(formatter, "certification defeater failed: {error}"),
            Self::EmptyNodeField => formatter.write_str(
                "evidence node identity, subject, producer, and version must be nonempty",
            ),
            Self::InvalidSchemaVersion(value) => write!(
                formatter,
                "unsupported Evidence Graph schema version {value}"
            ),
            Self::NonCanonicalNodeOrdering => {
                formatter.write_str("evidence nodes are not strictly ordered by content identity")
            }
            Self::NonCanonicalInputOrdering(node) => write!(
                formatter,
                "evidence node `{node}` inputs are not strictly ordered"
            ),
            Self::NodeDigestMismatch(node) => write!(
                formatter,
                "evidence node `{node}` digest does not match canonical content"
            ),
            Self::DuplicateNode(node) => write!(formatter, "duplicate evidence node `{node}`"),
            Self::ConflictingSemanticNode { kind, subject } => write!(
                formatter,
                "conflicting evidence nodes claim semantic identity `{kind}:{subject}`"
            ),
            Self::MissingInput { node, input } => write!(
                formatter,
                "evidence node `{node}` references missing input `{input}`"
            ),
            Self::MissingRoot(root) => write!(formatter, "root obligation `{root}` does not exist"),
            Self::Cycle(node) => write!(formatter, "evidence dependency cycle contains `{node}`"),
            Self::InvalidProfile => {
                formatter.write_str("certification profile identity or version is invalid")
            }
            Self::WeakenedFullProfile => formatter
                .write_str("CERT-FULL-SNAPSHOT-V1 cannot weaken any mandatory obligation class"),
            Self::InvalidSuiteExecution => formatter.write_str(
                "Native suite execution evidence has an invalid identity, inventory, or outcome",
            ),
            Self::NonCanonicalTestInventory => formatter
                .write_str("Rust suite eligible/ignored inventories must be strictly sorted"),
            Self::ContradictoryTestEligibility => {
                formatter.write_str("a Rust Test ID cannot be both eligible and ignored")
            }
            Self::TestInventoryDigestMismatch => formatter
                .write_str("Rust test inventory digest does not match normalized eligibility"),
            Self::SuiteSubjectMismatch => formatter.write_str(
                "Native suite execution evidence refers to a different certification source digest",
            ),
            Self::DuplicateArtifact(value) => {
                write!(formatter, "duplicate artifact evidence `{value}`")
            }
            Self::DuplicateDefeater(value) => {
                write!(formatter, "duplicate defeater evidence `{value}`")
            }
            Self::DuplicateRuleEvidence(value) => {
                write!(formatter, "duplicate rule evidence `{value}`")
            }
            Self::NonCanonicalApplicableRules => {
                formatter.write_str("applicable Standard rule identities must be strictly sorted")
            }
            Self::UnexpectedRuleEvidence(value) => {
                write!(formatter, "rule evidence `{value}` is not applicable")
            }
            Self::DuplicateRequirement(value) => {
                write!(formatter, "duplicate Requirement evidence `{value}`")
            }
            Self::DuplicateBehavioralRealization(value) => write!(
                formatter,
                "duplicate behavioral realization evidence `{value}`"
            ),
            Self::DuplicateGeneratedVerification(value) => write!(
                formatter,
                "duplicate generated verification obligation `{value}`"
            ),
            Self::DuplicateTrustedAssertion(value) => {
                write!(formatter, "duplicate trusted assertion `{value}`")
            }
            Self::UnknownVerificationObligation(value) => write!(
                formatter,
                "verification binding references absent obligation `{value}`"
            ),
            Self::ForeignVerificationBinding {
                obligation,
                expected,
                actual,
            } => write!(
                formatter,
                "verification binding `{obligation}` belongs to `{actual}`, expected `{expected}`"
            ),
            Self::InvalidVerificationBinding(value) => write!(
                formatter,
                "verification binding `{value}` must contain strictly sorted Test IDs"
            ),
            Self::DuplicateVerificationBinding(value) => {
                write!(formatter, "duplicate verification binding `{value}`")
            }
        }
    }
}

impl Error for CertificationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Json(error) => Some(error),
            Self::Defeater(error) => Some(error),
            Self::Provider(error) => Some(error),
            _ => None,
        }
    }
}

impl From<serde_json::Error> for CertificationError {
    fn from(value: serde_json::Error) -> Self {
        Self::Json(value)
    }
}

impl From<DefeaterError> for CertificationError {
    fn from(value: DefeaterError) -> Self {
        Self::Defeater(value)
    }
}
