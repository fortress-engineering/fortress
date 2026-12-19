//! Certification conformance tests.

use std::collections::{BTreeMap, BTreeSet};

use fortress_core::certification::{
    ArtifactEvidenceInput, BehavioralProjectionInput, BehavioralRealizationEvidenceInput,
    CertificationInput, CertificationObligationKind, CertificationProfile, CertificationStatus,
    EvidenceClass, EvidenceGraph, EvidenceNode, EvidenceResult, GeneratedVerificationInput,
    GeneratedVerificationKind, GoSuiteExecution, GoSuiteOutcome, GoSuitePackageExecution,
    GoSuiteTestExecution, MANDATORY_SEMANTIC_ARTIFACTS, ProfileIdentity, RequirementEvidenceInput,
    RuleEvidenceInput, RustSuiteExecution, StandardIdentity, TrustedAssertionInput,
    VerificationBinding, VerifiedBehavioralState, certification_source_digest,
    compile_certification, compile_certification_go, test_inventory_digest,
};
use fortress_core::finding::{
    Defeater, DefeaterKind, DefeaterRetirementCondition, DefeaterScope, DefeaterScopeKind,
    DefeaterStrength,
};
use fortress_core::go_suite::GoTestOutcome;
use fortress_core::profile::RequiredEvidenceDescriptor;

/// `T-AF-CERTIFICATION-0001-R06-015`
/// Fortress requirement: AF-CERTIFICATION-0001-R06
#[test]
fn controlled_cargo_common_reporting_preserves_original_gates_and_unknown_member_failures() {
    use fortress_core::certification::{
        CertificationSourceIdentity, compile_certification_with_provider,
    };
    use fortress_core::declaration::DeclarationBinding;
    use fortress_core::provider::{ProviderOutcome, normalize_controlled_cargo};
    let mut input = input();
    let subject = format!("sha256:{}", "a".repeat(64));
    input.source_digest = subject.clone();
    input.suite_execution.certification_source_digest = subject.clone();
    let source = CertificationSourceIdentity {
        digest: subject.clone(),
        test_inventory_digest: input.suite_execution.test_inventory_digest.clone(),
        eligible_test_ids: input.suite_execution.eligible_test_ids.clone(),
        ignored_test_ids: input.suite_execution.ignored_test_ids.clone(),
    };
    let binding = DeclarationBinding {
        subject_ref: subject,
        context_ref: format!("sha256:{}", "b".repeat(64)),
        authority_ref: format!("sha256:{}", "c".repeat(64)),
    };
    let (envelope, _) =
        normalize_controlled_cargo(&input.suite_execution, &source, &binding).unwrap();
    assert!(envelope.full_success());
    assert_eq!(envelope.authenticity, "UNVERIFIED");
    assert!(
        !envelope
            .run_manifest
            .as_ref()
            .unwrap()
            .execution
            .dependencies_complete
    );
    let legacy = compile_certification(&input).unwrap();
    let current =
        compile_certification_with_provider(&input, &source, &binding, &envelope).unwrap();
    assert_eq!(
        legacy.certification.status(),
        current.certification.status()
    );
    let graph = serde_json::to_value(&current.evidence_graph).unwrap();
    assert!(
        graph["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["kind"] == "controlled_cargo_provider_envelope"
                && n["evidence_class"] == "OBSERVATION")
    );
    let mut forged = envelope;
    forged.observations[0].outcome = ProviderOutcome::Unknown;
    assert!(compile_certification_with_provider(&input, &source, &binding, &forged).is_err());
    input.suite_execution.passed = false;
    let (failed, _) =
        normalize_controlled_cargo(&input.suite_execution, &source, &binding).unwrap();
    assert!(!failed.full_success());
    assert_eq!(failed.invocation.succeeded, Some(false));
    assert!(
        failed
            .observations
            .iter()
            .all(|row| row.outcome == ProviderOutcome::Unknown && row.attempts.is_none())
    );
    assert_eq!(
        compile_certification(&input)
            .unwrap()
            .certification
            .status(),
        compile_certification_with_provider(&input, &source, &binding, &failed)
            .unwrap()
            .certification
            .status()
    );
}

/// `T-AF-CERTIFICATION-0001-R06-016`
/// Fortress requirement: AF-CERTIFICATION-0001-R06
#[test]
fn empty_declared_test_members_cannot_vacuously_verify_a_feature_requirement() {
    let mut input = input();
    input.requirements[0].test_ids.clear();
    let product = compile_certification(&input).unwrap();
    let requirement = product
        .certification
        .obligations()
        .iter()
        .find(|o| o.kind == CertificationObligationKind::FeatureRequirement)
        .unwrap();
    assert_eq!(requirement.status, CertificationStatus::Missing);
    assert!(requirement.reason.contains("inventory is empty"));
}

fn input() -> CertificationInput {
    let source_digest = "sha256:subject".to_owned();
    let eligible_test_ids = vec!["T-AF-CERTIFICATION-0001-R01-001".to_owned()];
    CertificationInput {
        project_id: "PF-FORTRESS-0001".into(),
        source_digest: source_digest.clone(),
        standard: StandardIdentity {
            id: "STD-FORTRESS-0001".into(),
            edition: "2026.1-draft".into(),
        },
        finding_governance_digest: None,
        profile: CertificationProfile::full_snapshot(),
        artifacts: MANDATORY_SEMANTIC_ARTIFACTS
            .iter()
            .map(|kind| ArtifactEvidenceInput {
                kind: (*kind).into(),
                digest: format!("sha256:{kind}"),
                schema: "v1".into(),
                current: true,
                input_refs: Vec::new(),
                evidence_class: match *kind {
                    "ccg" | "intended_bfg" => EvidenceClass::Authority,
                    "psm" => EvidenceClass::Observation,
                    _ => EvidenceClass::StaticProof,
                },
                unsupported: Vec::new(),
            })
            .collect(),
        defeaters: Vec::new(),
        applicable_rules: vec!["STD-ID-001".into()],
        assurance_requirements: Vec::new(),
        available_assurance_evidence: BTreeSet::new(),
        rules: vec![RuleEvidenceInput {
            rule_id: "STD-ID-001".into(),
            result: EvidenceResult::Pass,
            current: true,
            finding_fingerprints: Vec::new(),
            finding_governance: Vec::new(),
            input_refs: Vec::new(),
        }],
        requirements: vec![RequirementEvidenceInput {
            feature_id: "AF-CERTIFICATION-0001".into(),
            requirement_id: "AF-CERTIFICATION-0001-R01".into(),
            test_ids: eligible_test_ids.clone(),
        }],
        suite_execution: RustSuiteExecution {
            executor: "fortress-local-rust-executor".into(),
            executor_version: "1.0.0".into(),
            toolchain: "1.97.1".into(),
            certification_source_digest: source_digest,
            test_inventory_digest: test_inventory_digest(&eligible_test_ids, &[]),
            canonical_unfiltered: true,
            passed: true,
            eligible_test_ids,
            ignored_test_ids: Vec::new(),
        },
        behavioral_realizations: Vec::new(),
        generated_verification: Vec::new(),
        verification_bindings: Vec::new(),
        trusted_assertions: Vec::new(),
        behavioral_projection: Vec::new(),
    }
}

/// `T-GO-CERTIFICATION-SUITE-001`
/// Fortress classification: infrastructure
/// Controlled Go evidence enters the same obligation evaluator with distinct identity.
#[test]
fn go_suite_uses_shared_certification_without_rust_execution_claims() {
    let mut input = go_certification_input();
    let products = compile_certification_go(&input).unwrap();
    assert_eq!(products.certification.status(), CertificationStatus::Pass);
    let graph = serde_json::to_value(&products.evidence_graph).unwrap();
    let nodes = graph["nodes"].as_array().unwrap();
    assert!(
        nodes
            .iter()
            .any(|node| node["kind"] == "go_workspace_suite_execution"
                && node["payload"]["go_execution"]["tests"][0]["outcome"] == "PASS")
    );
    assert!(nodes.iter().any(|node| node["kind"] == "go_test_execution"));
    assert!(
        !nodes
            .iter()
            .any(|node| node["kind"] == "rust_workspace_suite_execution")
    );
    let source = fortress_core::certification::CertificationSourceIdentity {
        digest: input.source_digest.clone(),
        test_inventory_digest: input.suite_execution.test_inventory_digest.clone(),
        eligible_test_ids: input.suite_execution.eligible_test_ids.clone(),
        ignored_test_ids: Vec::new(),
    };
    let binding = fortress_core::declaration::DeclarationBinding {
        subject_ref: input.source_digest.clone(),
        context_ref: format!("sha256:{}", "a".repeat(64)),
        authority_ref: input.suite_execution.authority_digest.clone(),
    };
    check_go_provider_binding(&input, &source, &binding);
    check_go_native_identity(&input.suite_execution);
    let mut filtered = input.suite_execution.clone();
    filtered.canonical_unfiltered = false;
    let (filtered, _) =
        fortress_core::provider::normalize_controlled_go(&filtered, &source, &binding).unwrap();
    assert!(!filtered.inventory_accounted() && !filtered.full_success());
    assert_eq!(
        filtered.observations[0].outcome,
        fortress_core::provider::ProviderOutcome::Unknown
    );
    input.suite_execution.tests[0].outcome = GoTestOutcome::Fail;
    assert!(
        compile_certification_go(&input).is_err(),
        "a passing suite claim cannot conceal a failed native Test"
    );
    input.suite_execution.outcome.passed = false;
    let (failed, _) =
        fortress_core::provider::normalize_controlled_go(&input.suite_execution, &source, &binding)
            .unwrap();
    assert_eq!(
        failed.observations[0].outcome,
        fortress_core::provider::ProviderOutcome::Failed
    );
    assert!(!failed.full_success());
    assert_eq!(
        compile_certification_go(&input)
            .unwrap()
            .certification
            .status(),
        CertificationStatus::Fail
    );
    input.suite_execution.tests[0].outcome = GoTestOutcome::Skip;
    let (skipped, _) =
        fortress_core::provider::normalize_controlled_go(&input.suite_execution, &source, &binding)
            .unwrap();
    assert_eq!(
        skipped.observations[0].outcome,
        fortress_core::provider::ProviderOutcome::Skipped
    );
    assert!(!skipped.inventory_accounted());
    assert_eq!(
        compile_certification_go(&input)
            .unwrap()
            .certification
            .status(),
        CertificationStatus::Fail
    );
    check_skipped_descendants(&mut input, &source, &binding);
    input.suite_execution.tests[0].outcome = GoTestOutcome::Missing;
    assert!(
        compile_certification_go(&input).is_err(),
        "missing terminal Go result cannot claim a complete suite"
    );
    input.suite_execution.tests[0].outcome = GoTestOutcome::Fail;
    input.suite_execution.outcome.complete = false;
    assert!(
        compile_certification_go(&input).is_err(),
        "missing native terminal results cannot be treated as a failed complete suite"
    );
}

fn check_skipped_descendants(
    input: &mut CertificationInput<GoSuiteExecution>,
    source: &fortress_core::certification::CertificationSourceIdentity,
    binding: &fortress_core::declaration::DeclarationBinding,
) {
    input.suite_execution.tests[0].outcome = GoTestOutcome::PassWithSkippedSubtests;
    let (partial, _) =
        fortress_core::provider::normalize_controlled_go(&input.suite_execution, source, binding)
            .unwrap();
    assert_eq!(
        partial.observations[0].outcome,
        fortress_core::provider::ProviderOutcome::Skipped
    );
    assert!(!partial.inventory_accounted());
    let partial = compile_certification_go(input).unwrap();
    assert_eq!(partial.certification.status(), CertificationStatus::Fail);
    let graph = serde_json::to_value(&partial.evidence_graph).unwrap();
    let nodes = graph["nodes"].as_array().unwrap();
    assert!(
        nodes
            .iter()
            .any(|node| node["kind"] == "go_workspace_suite_execution"
                && node["payload"]["go_execution"]["tests"][0]["outcome"]
                    == "PASS_WITH_SKIPPED_SUBTESTS")
    );
    assert!(!nodes.iter().any(|node| node["kind"] == "go_test_execution"));
}
fn check_go_native_identity(suite: &GoSuiteExecution) {
    let mut testless = suite.clone();
    let mut support = testless.packages[0].clone();
    support.package.push_str("/support");
    support.compiled_binary_digest = None;
    testless.package_paths.push(support.package.clone());
    testless.packages.push(support);
    assert!(testless.validate().is_err());
    testless.executor_version = "0.2.0".into();
    testless.validate().unwrap();
    testless.packages[0].compiled_binary_digest = None;
    assert!(testless.validate().is_err());
    let mut altered = suite.clone();
    altered.tests[0].name.push_str("/child");
    assert!(altered.validate().is_err());
    let mut duplicate = suite.clone();
    let mut second = duplicate.tests[0].clone();
    second.id.push_str("-002");
    duplicate.eligible_test_ids.push(second.id.clone());
    duplicate.tests.push(second);
    duplicate.test_inventory_digest = test_inventory_digest(&duplicate.eligible_test_ids, &[]);
    assert!(duplicate.validate().is_err());
    duplicate.tests[1].name = "TestOther".into();
    duplicate.validate().unwrap();
}

fn go_certification_input() -> CertificationInput<GoSuiteExecution> {
    let mut base = input();
    let subject = format!("sha256:{}", "0".repeat(64));
    base.source_digest.clone_from(&subject);
    let id = base.requirements[0].test_ids[0].clone();
    let eligible_test_ids = vec![id.clone()];
    let go = GoSuiteExecution {
        executor: "fortress-controlled-go-executor".into(),
        executor_version: "1.0.0".into(),
        toolchain: "go version go1.22.12 windows/amd64".into(),
        tool_digest: format!("sha256:{}", "1".repeat(64)),
        repository_digest: format!("sha256:{}", "7".repeat(64)),
        certification_source_digest: subject,
        source_view_digest: format!("sha256:{}", "2".repeat(64)),
        authority_digest: format!("sha256:{}", "3".repeat(64)),
        mapping_digest: format!("sha256:{}", "4".repeat(64)),
        selection_digest: format!("sha256:{}", "5".repeat(64)),
        report_digest: format!("sha256:{}", "6".repeat(64)),
        package_paths: vec!["example.test/alpha".into()],
        packages: vec![GoSuitePackageExecution {
            package: "example.test/alpha".into(),
            native_list_digest: format!("sha256:{}", "8".repeat(64)),
            compiled_binary_digest: Some(format!("sha256:{}", "9".repeat(64))),
        }],
        test_inventory_digest: test_inventory_digest(&eligible_test_ids, &[]),
        eligible_test_ids,
        ignored_test_ids: Vec::new(),
        canonical_unfiltered: true,
        outcome: GoSuiteOutcome {
            complete: true,
            fresh: true,
            passed: true,
        },
        tests: vec![GoSuiteTestExecution {
            id,
            package: "example.test/alpha".into(),
            name: "TestAlpha".into(),
            outcome: GoTestOutcome::Pass,
        }],
    };
    let wire = serde_json::to_value(&go).unwrap();
    assert!(wire.get("outcome").is_none());
    for key in ["complete", "fresh", "passed"] {
        assert_eq!(wire[key], true);
    }
    assert_eq!(
        serde_json::from_value::<GoSuiteExecution>(wire).unwrap(),
        go
    );
    let CertificationInput {
        project_id,
        source_digest,
        standard,
        finding_governance_digest,
        profile,
        artifacts,
        defeaters,
        applicable_rules,
        assurance_requirements,
        available_assurance_evidence,
        rules,
        requirements,
        suite_execution: _,
        behavioral_realizations,
        generated_verification,
        verification_bindings,
        trusted_assertions,
        behavioral_projection,
    } = base;
    CertificationInput {
        project_id,
        source_digest,
        standard,
        finding_governance_digest,
        profile,
        artifacts,
        defeaters,
        applicable_rules,
        assurance_requirements,
        available_assurance_evidence,
        rules,
        requirements,
        suite_execution: go,
        behavioral_realizations,
        generated_verification,
        verification_bindings,
        trusted_assertions,
        behavioral_projection,
    }
}

fn check_go_provider_binding(
    input: &CertificationInput<GoSuiteExecution>,
    source: &fortress_core::certification::CertificationSourceIdentity,
    binding: &fortress_core::declaration::DeclarationBinding,
) {
    let (envelope, _) =
        fortress_core::provider::normalize_controlled_go(&input.suite_execution, source, binding)
            .unwrap();
    assert_eq!(
        envelope.format,
        fortress_core::provider::ProviderFormat::GoSuite
    );
    assert!(envelope.full_success());
    let mut distinct_application = binding.clone();
    distinct_application.authority_ref = format!("sha256:{}", "b".repeat(64));
    let (reconciled, _) = fortress_core::provider::normalize_controlled_go_reconciled(
        &input.suite_execution,
        source,
        &distinct_application,
        &input.suite_execution.authority_digest,
        &distinct_application.authority_ref,
    )
    .unwrap();
    assert!(reconciled.full_success());
    assert!(
        fortress_core::provider::normalize_controlled_go_reconciled(
            &input.suite_execution,
            source,
            &distinct_application,
            "sha256:forged-authored-authority",
            &distinct_application.authority_ref,
        )
        .is_err()
    );
    assert!(
        fortress_core::provider::normalize_controlled_go_reconciled(
            &input.suite_execution,
            source,
            &distinct_application,
            &input.suite_execution.authority_digest,
            "sha256:forged-application-authority",
        )
        .is_err()
    );
    let with_provider = fortress_core::certification::compile_certification_go_with_provider(
        input, source, binding, &envelope,
    )
    .unwrap();
    assert_eq!(
        with_provider.certification.status(),
        CertificationStatus::Pass
    );
    let graph = serde_json::to_value(&with_provider.evidence_graph).unwrap();
    assert!(
        graph["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|node| node["kind"] == "controlled_go_provider_envelope")
    );
    let mut forged = envelope.clone();
    forged.observations[0].outcome = fortress_core::provider::ProviderOutcome::Failed;
    assert!(
        fortress_core::certification::compile_certification_go_with_provider(
            input, source, binding, &forged,
        )
        .is_err()
    );
}

/// `T-AF-CERTIFICATION-0001-R01-001`
/// Fortress requirement: AF-CERTIFICATION-0001-R01
#[test]
fn content_addressed_dag_is_deterministic_and_valid() {
    let first = compile_certification(&input()).expect("compile");
    let second = compile_certification(&input()).expect("compile");
    assert_eq!(first.evidence_graph, second.evidence_graph);
    assert_eq!(
        first.certification.certification_digest(),
        second.certification.certification_digest()
    );
    assert_eq!(
        first.evidence_graph.to_json_pretty().unwrap(),
        second.evidence_graph.to_json_pretty().unwrap()
    );
    assert_eq!(first.certification.status(), CertificationStatus::Pass);
    first.evidence_graph.validate().expect("valid graph");
}

/// `T-AF-CERTIFICATION-0001-R02-004`
/// Fortress requirement: AF-CERTIFICATION-0001-R02
#[test]
fn assurance_requirement_manifest_reports_missing_evidence_separately() {
    let mut input = input();
    input.assurance_requirements = vec![
        serde_json::from_str::<RequiredEvidenceDescriptor>(
            r#"{"id":"SEMANTIC-EVALUABILITY","semantic_scope":"PROGRAM_SEMANTICS","evidence_class":"STATIC_PROOF"}"#,
        )
        .expect("requirement descriptor"),
    ];
    let products = compile_certification(&input).expect("certification compiles");
    let obligation = products
        .certification
        .obligations()
        .iter()
        .find(|obligation| obligation.kind == CertificationObligationKind::AssuranceEvidence)
        .expect("assurance obligation");
    assert_eq!(obligation.status, CertificationStatus::Missing);
    assert!(obligation.reason.starts_with("REQUIRED_EVIDENCE_MISSING:"));
}

/// `T-AF-CERTIFICATION-0001-R01-004`
/// Fortress requirement: AF-CERTIFICATION-0001-R01
#[test]
fn semantic_defeaters_are_first_class_dag_dependencies() {
    let mut input = input();
    input.applicable_rules = vec!["ARCH-SEMANTIC-001".into()];
    input.rules[0].rule_id = "ARCH-SEMANTIC-001".into();
    let defeater = Defeater::new(
        DefeaterKind::NoSemanticCoverage,
        DefeaterStrength::Defeating,
        "fortress-semantic-conformance",
        "4.0.0",
        DefeaterScope::new(
            DefeaterScopeKind::SemanticClaim,
            "semantic_claim:v1:sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        )
        .unwrap(),
        "NO_SEMANTIC_COVERAGE",
        BTreeMap::from([
            ("analysed_source_files".into(), "0".into()),
            ("governed_source_files".into(), "3".into()),
        ]),
        vec!["sha256:psm".into()],
        DefeaterRetirementCondition::SemanticCoverageEstablished,
    )
    .unwrap();
    let defeater_id = defeater.id().to_owned();
    input.defeaters.push(defeater);

    let products = compile_certification(&input).unwrap();
    let node = products
        .evidence_graph
        .nodes()
        .iter()
        .find(|node| node.evidence_class() == EvidenceClass::Defeater)
        .unwrap();
    assert_eq!(node.kind(), "defeater");
    assert_eq!(node.subject(), defeater_id);
    let rule = products
        .evidence_graph
        .nodes()
        .iter()
        .find(|node| {
            node.kind() == "standard_rule_evaluation" && node.subject() == "ARCH-SEMANTIC-001"
        })
        .unwrap();
    assert!(rule.inputs().contains(&node.id().to_owned()));
    assert_eq!(products.evidence_graph.coverage().defeater, 1);
}

/// `T-AF-CERTIFICATION-0001-R01-005`
/// Fortress requirement: AF-CERTIFICATION-0001-R01
#[test]
fn stale_artifact_generates_defeating_freshness_evidence() {
    let mut input = input();
    input.artifacts[0].current = false;
    let products = compile_certification(&input).unwrap();
    assert_eq!(products.certification.status(), CertificationStatus::Stale);
    let json = products.evidence_graph.to_json_pretty().unwrap();
    assert!(json.contains("\"kind\": \"STALE_INPUT\""));
    assert!(json.contains("\"strength\": \"DEFEATING\""));
    assert!(json.contains("\"retirement_condition\": \"INPUT_CURRENT\""));
}

/// `T-AF-CERTIFICATION-0001-R01-006`
/// Fortress requirement: AF-CERTIFICATION-0001-R01
#[test]
fn canonical_defeater_vocabulary_and_scopes_are_deterministic() {
    let kinds = [
        DefeaterKind::NoSemanticCoverage,
        DefeaterKind::PartialSemanticCoverage,
        DefeaterKind::UnresolvedCallPath,
        DefeaterKind::UnclassifiedOperation,
        DefeaterKind::UnsupportedConstruct,
        DefeaterKind::AnalyserLimit,
        DefeaterKind::EvidenceProvenanceDoubt,
        DefeaterKind::StaleInput,
        DefeaterKind::AuthoritySuperseded,
    ];
    let scopes = [
        DefeaterScopeKind::Module,
        DefeaterScopeKind::Symbol,
        DefeaterScopeKind::OperationSite,
        DefeaterScopeKind::SemanticClaim,
        DefeaterScopeKind::Artifact,
        DefeaterScopeKind::Obligation,
    ];
    let retirements = [
        DefeaterRetirementCondition::SemanticCoverageEstablished,
        DefeaterRetirementCondition::FullSemanticCoverageEstablished,
        DefeaterRetirementCondition::CallResolved,
        DefeaterRetirementCondition::OperationClassified,
        DefeaterRetirementCondition::ConstructSupported,
        DefeaterRetirementCondition::AnalyserSupportEstablished,
        DefeaterRetirementCondition::ProductionCapableEvidenceEstablished,
        DefeaterRetirementCondition::InputCurrent,
        DefeaterRetirementCondition::CurrentAuthorityReevaluated,
    ];
    let mut ids = BTreeSet::new();
    for (index, kind) in kinds.into_iter().enumerate() {
        let build = |inputs: Vec<String>| {
            Defeater::new(
                kind,
                if index % 2 == 0 {
                    DefeaterStrength::Defeating
                } else {
                    DefeaterStrength::Limiting
                },
                "fortress-test",
                "1.0.0",
                DefeaterScope::new(scopes[index % scopes.len()], format!("subject:{index}"))
                    .unwrap(),
                kind.as_str(),
                BTreeMap::from([("fact".into(), index.to_string())]),
                inputs,
                retirements[index],
            )
            .unwrap()
        };
        let first = build(vec!["sha256:b".into(), "sha256:a".into()]);
        let second = build(vec!["sha256:a".into(), "sha256:b".into()]);
        assert_eq!(first, second);
        assert!(ids.insert(first.id().to_owned()));
    }
}

/// `T-AF-CERTIFICATION-0001-R01-007`
/// Fortress requirement: AF-CERTIFICATION-0001-R01
#[test]
fn analyzer_capability_manifest_becomes_one_limiting_artifact_defeater() {
    let mut input = input();
    input.artifacts[0].unsupported =
        vec!["macro_expansion".into(), "receiver_type_propagation".into()];
    let products = compile_certification(&input).unwrap();
    assert_eq!(products.certification.status(), CertificationStatus::Pass);
    let json = products.evidence_graph.to_json_pretty().unwrap();
    assert!(json.contains("\"kind\": \"ANALYSER_LIMIT\""));
    assert!(json.contains("\"strength\": \"LIMITING\""));
    assert!(json.contains("macro_expansion,receiver_type_propagation"));
    assert_eq!(products.evidence_graph.coverage().defeater, 1);
}

/// `T-AF-CERTIFICATION-0001-R01-002`
/// Fortress requirement: AF-CERTIFICATION-0001-R01
#[test]
fn node_identity_excludes_its_own_id() {
    let a = EvidenceNode::new(
        "proof",
        "subject",
        EvidenceResult::Pass,
        Vec::new(),
        "producer",
        "1",
        EvidenceClass::StaticProof,
        serde_json::json!({"x": 1}),
    )
    .unwrap();
    let b = EvidenceNode::new(
        "proof",
        "subject",
        EvidenceResult::Pass,
        Vec::new(),
        "producer",
        "1",
        EvidenceClass::StaticProof,
        serde_json::json!({"x": 1}),
    )
    .unwrap();
    assert_eq!(a.id(), b.id());
}

/// `T-AF-CERTIFICATION-0001-R01-003`
/// Fortress requirement: AF-CERTIFICATION-0001-R01
#[test]
fn affected_closure_preserves_independent_evidence() {
    let products = compile_certification(&input()).unwrap();
    let source = products
        .evidence_graph
        .nodes()
        .iter()
        .find(|node| node.kind() == "certification_source_snapshot")
        .unwrap();
    let changed = BTreeSet::from([source.id().to_owned()]);
    let affected = products.evidence_graph.affected(&changed);
    assert!(affected.contains(products.certification.certification_digest()));
    assert!(affected.len() > 1);

    let changed = EvidenceNode::new(
        "authority",
        "changed",
        EvidenceResult::Observed,
        Vec::new(),
        "producer",
        "1",
        EvidenceClass::Authority,
        serde_json::json!({}),
    )
    .unwrap();
    let independent = EvidenceNode::new(
        "observation",
        "independent",
        EvidenceResult::Observed,
        Vec::new(),
        "producer",
        "1",
        EvidenceClass::Observation,
        serde_json::json!({}),
    )
    .unwrap();
    let dependent = EvidenceNode::new(
        "proof",
        "dependent",
        EvidenceResult::Pass,
        vec![changed.id().into()],
        "producer",
        "1",
        EvidenceClass::StaticProof,
        serde_json::json!({}),
    )
    .unwrap();
    let changed_id = changed.id().to_owned();
    let independent_id = independent.id().to_owned();
    let dependent_id = dependent.id().to_owned();
    let graph = EvidenceGraph::new(
        "sha256:subject",
        StandardIdentity {
            id: "STD-FORTRESS-0001".into(),
            edition: "1".into(),
        },
        ProfileIdentity {
            id: "CERT-FULL-SNAPSHOT-V1".into(),
            version: 1,
        },
        vec![changed, independent, dependent],
        vec![dependent_id.clone(), independent_id.clone()],
        Vec::new(),
    )
    .unwrap();
    let affected = graph.affected(&BTreeSet::from([changed_id]));
    assert!(affected.contains(&dependent_id));
    assert!(!affected.contains(&independent_id));
}

/// `T-AF-CERTIFICATION-0001-R02-001`
/// Fortress requirement: AF-CERTIFICATION-0001-R02
#[test]
fn certification_status_precedence_is_canonical() {
    assert_eq!(
        CertificationStatus::aggregate([CertificationStatus::Pass, CertificationStatus::Missing]),
        CertificationStatus::Missing
    );
    assert_eq!(
        CertificationStatus::aggregate([CertificationStatus::Stale, CertificationStatus::Fail]),
        CertificationStatus::Fail
    );
    assert_eq!(
        CertificationStatus::aggregate([CertificationStatus::Fail, CertificationStatus::Invalid]),
        CertificationStatus::Invalid
    );
}

/// `T-AF-CERTIFICATION-0001-R02-002`
/// Fortress requirement: AF-CERTIFICATION-0001-R02
#[test]
fn unsupported_rule_is_missing_not_pass() {
    let mut value = input();
    value.rules[0].result = EvidenceResult::Unsupported;
    assert_eq!(
        compile_certification(&value)
            .unwrap()
            .certification
            .status(),
        CertificationStatus::Missing
    );
    let mut stale = input();
    stale.rules[0].current = false;
    assert_eq!(
        compile_certification(&stale)
            .unwrap()
            .certification
            .status(),
        CertificationStatus::Stale
    );
    let mut absent = input();
    absent.rules.clear();
    assert_eq!(
        compile_certification(&absent)
            .unwrap()
            .certification
            .status(),
        CertificationStatus::Missing
    );
    let mut stale_artifact = input();
    stale_artifact.artifacts[0].current = false;
    assert_eq!(
        compile_certification(&stale_artifact)
            .unwrap()
            .certification
            .status(),
        CertificationStatus::Stale
    );
    let mut missing_artifact = input();
    missing_artifact.artifacts.remove(0);
    assert_eq!(
        compile_certification(&missing_artifact)
            .unwrap()
            .certification
            .status(),
        CertificationStatus::Missing
    );
}

/// `T-AF-CERTIFICATION-0001-R02-003`
/// Fortress requirement: AF-CERTIFICATION-0001-R02
#[test]
fn failed_rule_precedes_missing_evidence() {
    let mut value = input();
    value.rules[0].result = EvidenceResult::Fail;
    value.requirements[0]
        .test_ids
        .push("T-AF-MISSING-0001-R01-001".into());
    assert_eq!(
        compile_certification(&value)
            .unwrap()
            .certification
            .status(),
        CertificationStatus::Fail
    );
}

/// `T-AF-CERTIFICATION-0001-R03-001`
/// Fortress requirement: AF-CERTIFICATION-0001-R03
#[test]
fn filtered_or_ignored_test_cannot_verify_requirement() {
    assert_eq!(
        compile_certification(&input())
            .unwrap()
            .certification
            .status(),
        CertificationStatus::Pass
    );
    let mut filtered = input();
    filtered.suite_execution.canonical_unfiltered = false;
    assert_eq!(
        compile_certification(&filtered)
            .unwrap()
            .certification
            .status(),
        CertificationStatus::Missing
    );
    let mut ignored = input();
    let id = ignored.suite_execution.eligible_test_ids.remove(0);
    ignored.suite_execution.ignored_test_ids.push(id);
    ignored.suite_execution.test_inventory_digest = test_inventory_digest(
        &ignored.suite_execution.eligible_test_ids,
        &ignored.suite_execution.ignored_test_ids,
    );
    assert_eq!(
        compile_certification(&ignored)
            .unwrap()
            .certification
            .status(),
        CertificationStatus::Missing
    );
    let mut failed = input();
    failed.suite_execution.passed = false;
    assert_eq!(
        compile_certification(&failed)
            .unwrap()
            .certification
            .status(),
        CertificationStatus::Fail
    );
    let mut missing = input();
    missing.requirements[0]
        .test_ids
        .push("T-AF-CERTIFICATION-0001-R01-999".into());
    assert_eq!(
        compile_certification(&missing)
            .unwrap()
            .certification
            .status(),
        CertificationStatus::Missing
    );
    let mut stale = input();
    stale.suite_execution.certification_source_digest = "sha256:prior-subject".into();
    assert_eq!(
        compile_certification(&stale)
            .unwrap()
            .certification
            .status(),
        CertificationStatus::Stale
    );
    let mut corrupted_inventory = input();
    corrupted_inventory.suite_execution.test_inventory_digest = "sha256:forged".into();
    assert!(
        compile_certification(&corrupted_inventory)
            .unwrap_err()
            .to_string()
            .contains("inventory digest")
    );
}

/// `T-AF-CERTIFICATION-0001-R03-002`
/// Fortress requirement: AF-CERTIFICATION-0001-R03
#[test]
fn verification_binding_requires_responsible_testing_module() {
    let mut value = input();
    value
        .generated_verification
        .push(GeneratedVerificationInput {
            id: "VERIFY-ONE".into(),
            testing_module: "AF-ROOT-TESTING-0001".into(),
            kind: GeneratedVerificationKind::Behavioral,
            targets: vec!["CHK-ONE".into()],
        });
    value.verification_bindings.push(VerificationBinding {
        testing_module: "AF-FOREIGN-TESTING-0001".into(),
        obligation: "VERIFY-ONE".into(),
        tests: vec!["T-AF-CERTIFICATION-0001-R01-001".into()],
    });
    assert!(
        compile_certification(&value)
            .unwrap_err()
            .to_string()
            .contains("expected `AF-ROOT-TESTING-0001`")
    );
    let mut stale = input();
    stale.verification_bindings.push(VerificationBinding {
        testing_module: "AF-ROOT-TESTING-0001".into(),
        obligation: "VERIFY-STALE".into(),
        tests: vec!["T-AF-CERTIFICATION-0001-R01-001".into()],
    });
    assert!(
        compile_certification(&stale)
            .unwrap_err()
            .to_string()
            .contains("absent obligation")
    );
}

/// `T-AF-CERTIFICATION-0001-R03-003`
/// Fortress requirement: AF-CERTIFICATION-0001-R03
#[test]
fn trusted_assertion_remains_distinct_from_static_proof() {
    let mut value = input();
    value.trusted_assertions.push(TrustedAssertionInput {
        subject: "ASSERT-ATOMIC".into(),
        kind: "external_atomicity".into(),
        provenance: "x/_data/environment_contracts.json#/operations/0".into(),
    });
    let products = compile_certification(&value).unwrap();
    let assertion = products
        .evidence_graph
        .nodes()
        .iter()
        .find(|node| node.subject() == "ASSERT-ATOMIC")
        .unwrap();
    assert_eq!(assertion.evidence_class(), EvidenceClass::TrustedAssertion);
    assert_ne!(assertion.evidence_class(), EvidenceClass::StaticProof);
}

/// `T-AF-CERTIFICATION-0001-R04-001`
/// Fortress requirement: AF-CERTIFICATION-0001-R04
#[test]
fn source_digest_binds_every_supplied_authoritative_input() {
    let mut files = BTreeMap::from([("_code/lib.rs".into(), b"fn x() {}".to_vec())]);
    let first = certification_source_digest(&files);
    files.insert("__fortress/.fsconfig".into(), b"{}".to_vec());
    assert_ne!(first, certification_source_digest(&files));
    let second = certification_source_digest(&files);
    files.insert("_code/lib.rs".into(), b"fn y() {}".to_vec());
    assert_ne!(second, certification_source_digest(&files));
}

/// `T-AF-CERTIFICATION-0001-R04-002`
/// Fortress requirement: AF-CERTIFICATION-0001-R04
#[test]
fn verified_bfg_preserves_intended_realized_and_executed_dimensions() {
    let mut value = input();
    value
        .behavioral_realizations
        .push(BehavioralRealizationEvidenceInput {
            feature: "AF-FLOW-0001".into(),
            coherent: true,
            evidence_ref: String::new(),
        });
    value
        .generated_verification
        .push(GeneratedVerificationInput {
            id: "VERIFY-CHK".into(),
            testing_module: "AF-TESTING-0001".into(),
            kind: GeneratedVerificationKind::Behavioral,
            targets: vec!["CHK-ONE".into()],
        });
    value.verification_bindings.push(VerificationBinding {
        testing_module: "AF-TESTING-0001".into(),
        obligation: "VERIFY-CHK".into(),
        tests: vec!["T-AF-CERTIFICATION-0001-R01-001".into()],
    });
    value.behavioral_projection.push(BehavioralProjectionInput {
        feature: "AF-FLOW-0001".into(),
        checkpoints: vec!["CHK-ONE".into()],
        intended_edges: Vec::new(),
        realized_checkpoints: vec!["CHK-ONE".into()],
        realized_edges: Vec::new(),
        contradicted: false,
    });
    let products = compile_certification(&value).unwrap();
    let checkpoint = &products.verified_bfg.features()[0].checkpoints[0];
    assert!(checkpoint.intended && checkpoint.realized);
    assert_eq!(
        checkpoint.verification,
        VerifiedBehavioralState::VerifiedStaticAndExecuted
    );
    assert_eq!(
        products
            .evidence_graph
            .nodes()
            .iter()
            .filter(|node| node.evidence_class() == EvidenceClass::ExecutedScenario)
            .count(),
        1
    );

    let mut incomplete = value.clone();
    incomplete.verification_bindings[0]
        .tests
        .push("T-AF-CERTIFICATION-0001-R01-099".into());
    let partial = compile_certification(&incomplete).unwrap();
    let element = &partial.verified_bfg.features()[0].checkpoints[0];
    assert_eq!(
        element.verification,
        VerifiedBehavioralState::RealizedStatic
    );
    assert!(element.evidence_refs.is_empty());

    let mut stale = value;
    stale.suite_execution.certification_source_digest = "sha256:prior-subject".into();
    let stale_products = compile_certification(&stale).unwrap();
    assert_eq!(
        stale_products.verified_bfg.features()[0].checkpoints[0].verification,
        VerifiedBehavioralState::StaleEvidence
    );
}

/// `T-AF-CERTIFICATION-0001-R04-003`
/// Fortress requirement: AF-CERTIFICATION-0001-R04
#[test]
fn graph_constructor_rejects_missing_refs() {
    let node = EvidenceNode::new(
        "proof",
        "subject",
        EvidenceResult::Pass,
        vec!["sha256:missing".into()],
        "producer",
        "1",
        EvidenceClass::StaticProof,
        serde_json::json!({}),
    )
    .unwrap();
    let graph = EvidenceGraph::new(
        "sha256:subject",
        StandardIdentity {
            id: "STD-FORTRESS-0001".into(),
            edition: "1".into(),
        },
        ProfileIdentity {
            id: "CERT-FULL-SNAPSHOT-V1".into(),
            version: 1,
        },
        vec![node],
        Vec::new(),
        Vec::new(),
    );
    assert!(graph.unwrap_err().to_string().contains("missing input"));

    let products = compile_certification(&input()).unwrap();
    let mut corrupted = serde_json::to_value(&products.evidence_graph).unwrap();
    corrupted["nodes"][0]["subject"] = serde_json::json!("corrupted");
    let corrupted: EvidenceGraph = serde_json::from_value(corrupted).unwrap();
    assert!(
        corrupted
            .validate()
            .unwrap_err()
            .to_string()
            .contains("digest does not match")
    );

    let mut cyclic = serde_json::to_value(&products.evidence_graph).unwrap();
    let first = cyclic["nodes"][0]["id"].as_str().unwrap().to_owned();
    let second = cyclic["nodes"][1]["id"].as_str().unwrap().to_owned();
    cyclic["nodes"][0]["inputs"] = serde_json::json!([second]);
    cyclic["nodes"][1]["inputs"] = serde_json::json!([first]);
    let cyclic: EvidenceGraph = serde_json::from_value(cyclic).unwrap();
    assert!(cyclic.validate().unwrap_err().to_string().contains("cycle"));

    let one = EvidenceNode::new(
        "proof",
        "same-subject",
        EvidenceResult::Pass,
        Vec::new(),
        "producer",
        "1",
        EvidenceClass::StaticProof,
        serde_json::json!({"variant": 1}),
    )
    .unwrap();
    let two = EvidenceNode::new(
        "proof",
        "same-subject",
        EvidenceResult::Fail,
        Vec::new(),
        "producer",
        "1",
        EvidenceClass::StaticProof,
        serde_json::json!({"variant": 2}),
    )
    .unwrap();
    assert!(
        EvidenceGraph::new(
            "sha256:subject",
            StandardIdentity {
                id: "STD-FORTRESS-0001".into(),
                edition: "1".into(),
            },
            ProfileIdentity {
                id: "CERT-FULL-SNAPSHOT-V1".into(),
                version: 1,
            },
            vec![one, two],
            Vec::new(),
            Vec::new(),
        )
        .unwrap_err()
        .to_string()
        .contains("conflicting evidence nodes")
    );
}
