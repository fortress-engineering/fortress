//! Universal Source Architecture conformance tests.

mod python_import_observation;
mod python_lexical_observation;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use fortress_core::audit::compile_repository_source_artifact_model;
use fortress_core::contract_coherency::{
    ContractCoherencyGraph, ContractStandardIndex, ModuleContract, compile_contract_coherency_graph,
};
use fortress_core::documentation::code_file_responsibilities;
use fortress_core::filing::{FilingSystemProfiles, analyze_project_filing_system};
use fortress_core::implementation_observation::{
    ImplementationObservationInput, SnapshotBoundFile, observe_cargo_analysis_territories,
    resolve_source_ownership,
};
use fortress_core::source_architecture::{
    ArchetypeResolution, GeneratedSource, LanguageAssignment, RegionCoverage, SEMANTIC_REGIONS,
    SOURCE_ARTIFACT_MODEL_SCHEMA, SemanticRegion, SourceArchitectureInput, SourceArtifactInput,
    SourceFindingKind, SourceObservation, SourceProfileRegistry, SourceProvenanceKind,
    SourceVerificationRelationship, evaluate_source_architecture, observe_rust_source_profile,
};
use serde_json::{Value, json};

const EDITION: &str = "1.0.0-draft.1";

fn canonical_contract(value: Value) -> Vec<u8> {
    serde_json::from_value::<ModuleContract>(value)
        .expect("fixture contract shape")
        .to_canonical_json()
        .expect("fixture contract serializes")
        .into_bytes()
}

fn contract(id: &str, display_name: &str, root: bool) -> Vec<u8> {
    let mut value = json!({
        "$schema": "urn:fortress:schema:v2:module-contract",
        "schema_version": 2,
        "id": id,
        "display_name": display_name,
        "provides": [],
        "requires": [],
        "relationships": [],
        "constraints": [],
        "guarantees": [],
        "features": [],
        "behavior": []
    });
    if root {
        value.as_object_mut().expect("object").insert(
            "ecosystem".into(),
            json!({
                "repository_grammar": 1,
                "standard": {"id": "STD-FIXTURE", "edition": EDITION}
            }),
        );
    }
    canonical_contract(value)
}

fn fixture_files(extension: &str) -> BTreeMap<String, Vec<u8>> {
    BTreeMap::from([
        ("README.md".into(), b"# Fixture\n".to_vec()),
        ("contract.json".into(), contract("PF-SOURCE-FIXTURE", "Fixture", true)),
        (
            format!("_code/artifact.{extension}"),
            b"fixture source bytes\n".to_vec(),
        ),
        (
            "_docs/code_docs.md".into(),
            format!(
                "# Code\n\n## Role\n\nFixture.\n\n## Execution\n\nFixture.\n\n## State\n\nFixture.\n\n## Failure Semantics\n\nFixture.\n\n## Files\n\n### [`artifact.{extension}`](../_code/artifact.{extension})\n\nOwns one coherent fixture responsibility.\n"
            )
            .into_bytes(),
        ),
    ])
}

fn fixture_ccg(files: &BTreeMap<String, Vec<u8>>) -> ContractCoherencyGraph {
    let compilation = compile_contract_coherency_graph(
        files,
        &ContractStandardIndex::new(
            "STD-FIXTURE",
            EDITION,
            ["SOURCE-ARTIFACT-001", "SOURCE-PROFILE-001"],
        ),
        None,
    );
    assert!(compilation.is_success(), "{:?}", compilation.violations());
    compilation.graph().expect("fixture CCG").clone()
}

#[allow(clippy::needless_pass_by_value)]
fn profile(
    language: &str,
    extension: &str,
    adapter: &str,
    version: &str,
    archetypes: Value,
) -> SourceProfileRegistry {
    SourceProfileRegistry::from_json_str(
        &serde_json::to_string_pretty(&json!({
            "$schema": "urn:fortress:schema:v1:source-profiles",
            "schema_version": 1,
            "profiles": [{
                "id": format!("PROFILE-{}", language.to_ascii_uppercase()),
                "language": language,
                "version": version,
                "extensions": [extension],
                "generated_source_recognition": "explicit fixture generator authority",
                "observation_adapter": adapter,
                "archetypes": archetypes,
                "semantic_region_mapping": [
                    {"fact": "declaration", "region": "DECLARATIONS"},
                    {"fact": "implementation", "region": "IMPLEMENTATION"}
                ],
                "visibility_mapping": [{"native": "public", "public": true}],
                "responsibility_required": true,
                "coverage_limitations": ["fixture-only observation"]
            }]
        }))
        .expect("profile JSON"),
    )
    .expect("valid profile")
}

fn archetype(id: &str, required: &[&str], allowed: &[&str], forbidden: &[&str]) -> Value {
    json!({
        "id": id,
        "required_regions": required,
        "allowed_regions": allowed,
        "forbidden_regions": forbidden
    })
}

fn artifact_inputs(
    files: &BTreeMap<String, Vec<u8>>,
    ccg: &ContractCoherencyGraph,
) -> Vec<SourceArtifactInput> {
    let paths = files.keys().cloned().collect::<Vec<_>>();
    let filing = analyze_project_filing_system(&paths, &FilingSystemProfiles::standard());
    filing
        .inventory()
        .entries()
        .iter()
        .filter(|entry| entry.element() == "code")
        .map(|entry| {
            let owner = ccg
                .module_paths()
                .iter()
                .find(|(_, path)| {
                    (path.is_empty() && entry.module() == ".") || path.as_str() == entry.module()
                })
                .map_or("UNKNOWN-MODULE", |(id, _)| id.as_str());
            let relative = entry.path().rsplit_once("/_code/").map_or_else(
                || entry.path().strip_prefix("_code/").unwrap_or(entry.path()),
                |(_, value)| value,
            );
            SourceArtifactInput::new(entry.path(), owner, relative)
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn evaluate(
    files: &BTreeMap<String, Vec<u8>>,
    profiles: &SourceProfileRegistry,
    language: &str,
    extension: &str,
    observations: &[SourceObservation],
    generated: &[GeneratedSource],
    verifications: &[SourceVerificationRelationship],
    responsibility: bool,
    adapters: &[&str],
) -> fortress_core::source_architecture::SourceArchitectureEvaluation {
    let ccg = fixture_ccg(files);
    let artifacts = artifact_inputs(files, &ccg);
    let responsibilities = if responsibility {
        code_file_responsibilities(files, &ccg).expect("canonical responsibility projection")
    } else {
        Vec::new()
    };
    let languages = [LanguageAssignment::new(
        extension,
        language,
        "fixture-language",
    )];
    let available_adapters = adapters
        .iter()
        .map(|value| (*value).to_owned())
        .collect::<BTreeSet<_>>();
    evaluate_source_architecture(&SourceArchitectureInput {
        project_id: Some("PF-SOURCE-FIXTURE"),
        source_identity: "sha256:fixture-source",
        artifacts: &artifacts,
        project_model_authority: "fixture-project-model",
        files,
        responsibilities: &responsibilities,
        profiles,
        languages: &languages,
        observations,
        archetype_observations: &[],
        profile_facts: &BTreeMap::new(),
        generated_sources: generated,
        verification_relationships: verifications,
        available_adapters: &available_adapters,
        available_adapters_by_path: &BTreeMap::new(),
        psm_digest: Some("sha256:fixture-psm"),
        standard_edition: EDITION,
    })
    .expect("source architecture evaluates")
}

fn observation(
    extension: &str,
    region: SemanticRegion,
    coverage: RegionCoverage,
    reference: &str,
) -> SourceObservation {
    SourceObservation::new(
        format!("_code/artifact.{extension}"),
        region,
        coverage,
        "fixture-adapter",
        reference,
        Some(1),
    )
}

fn kinds(
    evaluation: &fortress_core::source_architecture::SourceArchitectureEvaluation,
) -> BTreeSet<SourceFindingKind> {
    evaluation.model().artifacts()[0]
        .conclusions()
        .iter()
        .map(fortress_core::source_architecture::SourceConclusion::kind)
        .collect()
}

/// `T-AF-SOURCE-ARCHITECTURE-0001-R01-001`
/// Fortress requirement: AF-SOURCE-ARCHITECTURE-0001-R01
#[test]
fn canonical_documentation_parser_supplies_authoritative_responsibility() {
    let files = fixture_files("nom");
    let ccg = fixture_ccg(&files);
    let responsibilities = code_file_responsibilities(&files, &ccg).expect("catalog");
    assert_eq!(responsibilities.len(), 1);
    assert_eq!(responsibilities[0].source_path(), "_code/artifact.nom");
    assert_eq!(responsibilities[0].module_id(), "PF-SOURCE-FIXTURE");
    assert_eq!(
        responsibilities[0].responsibility(),
        "Owns one coherent fixture responsibility."
    );
}

/// `T-AF-SOURCE-ARCHITECTURE-0001-R01-002`
/// Fortress requirement: AF-SOURCE-ARCHITECTURE-0001-R01
#[test]
fn project_filing_ownership_and_content_identity_remain_separate() {
    let files = fixture_files("nom");
    let first = evaluate(
        &files,
        &SourceProfileRegistry::standard(),
        "nominal",
        "nom",
        &[],
        &[],
        &[],
        true,
        &[],
    );
    let mut changed = files.clone();
    changed.insert("_code/artifact.nom".into(), b"changed\n".to_vec());
    let second = evaluate(
        &changed,
        &SourceProfileRegistry::standard(),
        "nominal",
        "nom",
        &[],
        &[],
        &[],
        true,
        &[],
    );
    assert_eq!(
        first.model().artifacts()[0].id(),
        second.model().artifacts()[0].id()
    );
    assert_ne!(
        first.model().artifacts()[0].content_digest(),
        second.model().artifacts()[0].content_digest()
    );
    assert_eq!(
        first.model().artifacts()[0].module_id(),
        "PF-SOURCE-FIXTURE"
    );
}

/// `T-AF-SOURCE-ARCHITECTURE-0001-R01-003`
/// Fortress requirement: AF-SOURCE-ARCHITECTURE-0001-R01
#[test]
fn relocation_preserves_artifact_and_cross_module_semantic_identity() {
    fn moved_files(path: &str) -> BTreeMap<String, Vec<u8>> {
        BTreeMap::from([
            ("README.md".into(), b"# Root\n".to_vec()),
            ("contract.json".into(), contract("PF-MOVE", "Root", true)),
            (format!("{path}/README.md"), b"# Moved\n".to_vec()),
            (format!("{path}/contract.json"), contract("AF-MOVED-0001", "Moved", false)),
            (format!("{path}/_code/unit.nom"), b"same bytes\n".to_vec()),
            (
                format!("{path}/_docs/code_docs.md"),
                b"# Code\n\n## Role\n\nRole.\n\n## Execution\n\nExecution.\n\n## State\n\nState.\n\n## Failure Semantics\n\nFailure.\n\n## Files\n\n### [`unit.nom`](../_code/unit.nom)\n\nStable responsibility.\n".to_vec(),
            ),
        ])
    }
    fn model(
        files: &BTreeMap<String, Vec<u8>>,
    ) -> fortress_core::source_architecture::SourceArchitectureEvaluation {
        let ccg = fixture_ccg(files);
        let artifacts = artifact_inputs(files, &ccg);
        let responsibilities = code_file_responsibilities(files, &ccg).expect("catalog");
        let language = [LanguageAssignment::new("nom", "nominal", "fixture")];
        let source_path = files
            .keys()
            .find(|path| path.ends_with("/_code/unit.nom"))
            .expect("source");
        let observation = [SourceObservation::new(
            source_path,
            SemanticRegion::Dependencies,
            RegionCoverage::Observed,
            "fixture",
            "module:AF-OTHER-0001",
            None,
        )];
        evaluate_source_architecture(&SourceArchitectureInput {
            project_id: Some("PF-MOVE"),
            source_identity: "fixture",
            artifacts: &artifacts,
            project_model_authority: "fixture-project-model",
            files,
            responsibilities: &responsibilities,
            profiles: &SourceProfileRegistry::standard(),
            languages: &language,
            observations: &observation,
            archetype_observations: &[],
            profile_facts: &BTreeMap::new(),
            generated_sources: &[],
            verification_relationships: &[],
            available_adapters: &BTreeSet::new(),
            available_adapters_by_path: &BTreeMap::new(),
            psm_digest: None,
            standard_edition: EDITION,
        })
        .expect("model")
    }
    let before = model(&moved_files("old"));
    let after = model(&moved_files("new"));
    assert_eq!(
        before.model().artifacts()[0].id(),
        after.model().artifacts()[0].id()
    );
    let before_json = before.model().to_canonical_json().expect("json");
    let after_json = after.model().to_canonical_json().expect("json");
    assert!(before_json.contains("module:AF-OTHER-0001"));
    assert!(after_json.contains("module:AF-OTHER-0001"));
}

/// `T-AF-SOURCE-ARCHITECTURE-0001-R02-001`
/// Fortress requirement: AF-SOURCE-ARCHITECTURE-0001-R02
#[test]
fn universal_region_vocabulary_and_rust_standard_profile_are_stable() {
    assert_eq!(SEMANTIC_REGIONS.len(), 11);
    assert_eq!(SourceProfileRegistry::standard().profiles().len(), 2);
    assert_eq!(SEMANTIC_REGIONS[0], SemanticRegion::IdentityResponsibility);
    assert_eq!(
        SEMANTIC_REGIONS[10],
        SemanticRegion::VerificationRelationships
    );
}

/// `T-AF-SOURCE-ARCHITECTURE-0001-R02-006`
/// Fortress requirement: AF-SOURCE-ARCHITECTURE-0001-R02
#[test]
#[allow(clippy::too_many_lines)]
fn rust_profile_uses_cargo_roles_and_preserves_structural_visibility() {
    let files = BTreeMap::from([
        (
            "Cargo.toml".to_owned(),
            br#"[package]
name = "profile-fixture"
version = "0.1.0"
build = "build.rs"

[lib]
path = "src/lib.rs"

[[bin]]
name = "tool"
path = "src/bin/tool.rs"

[[test]]
name = "integration"
path = "tests/integration.rs"

[[bench]]
name = "measure"
path = "benches/measure.rs"

[[example]]
name = "demo"
path = "examples/demo.rs"
"#
            .to_vec(),
        ),
        ("build.rs".to_owned(), b"fn main() {}".to_vec()),
        ("src/bin/tool.rs".to_owned(), b"fn main() {}".to_vec()),
        (
            "tests/integration.rs".to_owned(),
            b"#[test] fn runs() {}".to_vec(),
        ),
        ("benches/measure.rs".to_owned(), b"fn main() {}".to_vec()),
        ("examples/demo.rs".to_owned(), b"fn main() {}".to_vec()),
        (
            "binary/Cargo.toml".to_owned(),
            b"[package]\nname = \"binary\"\nversion = \"0.1.0\"\n".to_vec(),
        ),
        ("binary/src/main.rs".to_owned(), b"fn main() {}".to_vec()),
        (
            "proc/Cargo.toml".to_owned(),
            b"[package]\nname = \"proc\"\nversion = \"0.1.0\"\n[lib]\nproc-macro = true\n".to_vec(),
        ),
        (
            "proc/src/lib.rs".to_owned(),
            b"extern crate proc_macro;".to_vec(),
        ),
        ("src/mod.rs".to_owned(), b"pub mod nested;".to_vec()),
        (
            "src/lib.rs".to_owned(),
            br"#![allow(dead_code)]
use std::fmt;
pub struct Public;
pub(crate) enum CrateOnly { Value }
static STATE: usize = 0;
trait Local { fn call(&self); }
impl Local for Public { fn call(&self) {} }
impl Public {
    pub(super) async fn execute(&self) -> Result<(), fmt::Error> { Ok(()) }
}
macro_rules! local { () => {} }
local!();
"
            .to_vec(),
        ),
    ]);
    let ownerships = resolve_source_ownership(files.keys().map(String::as_str), &[]);
    let input = ImplementationObservationInput::new_with_ownership(
        "sha256:rust-profile-fixture",
        files
            .iter()
            .map(|(path, bytes)| SnapshotBoundFile::from_bytes(path, bytes.clone()))
            .collect(),
        ownerships.clone(),
    );
    let cargo = observe_cargo_analysis_territories(&input).expect("Cargo roles observe");
    let artifacts = ownerships
        .iter()
        .map(|ownership| {
            SourceArtifactInput::new(
                ownership.source_path(),
                ownership.owner(),
                ownership.source_path(),
            )
        })
        .collect::<Vec<_>>();
    let projection =
        observe_rust_source_profile(&files, &artifacts, &cargo).expect("Rust profile observes");
    let roles = projection
        .archetypes()
        .iter()
        .map(|observation| (observation.path(), observation.candidates()))
        .collect::<BTreeMap<_, _>>();
    assert_eq!(roles["src/lib.rs"], ["RUST_CRATE_ROOT"]);
    assert_eq!(roles["binary/src/main.rs"], ["RUST_CRATE_ROOT"]);
    assert_eq!(roles["proc/src/lib.rs"], ["RUST_PROC_MACRO_CRATE_ROOT"]);
    assert_eq!(roles["src/bin/tool.rs"], ["RUST_BINARY_TARGET_ROOT"]);
    assert_eq!(roles["build.rs"], ["RUST_BUILD_SCRIPT"]);
    assert_eq!(roles["tests/integration.rs"], ["RUST_INTEGRATION_TEST"]);
    assert_eq!(roles["benches/measure.rs"], ["RUST_BENCHMARK"]);
    assert_eq!(roles["examples/demo.rs"], ["RUST_EXAMPLE"]);
    assert_eq!(roles["src/mod.rs"], ["RUST_MOD_MODULE"]);

    let facts = &projection.facts()["src/lib.rs"];
    assert!(
        facts.iter().any(|fact| {
            fact.kind() == "STRUCT_DECLARATION" && fact.visibility() == Some("PUB")
        })
    );
    assert!(facts.iter().any(|fact| {
        fact.kind() == "ENUM_DECLARATION" && fact.visibility() == Some("PUB_CRATE")
    }));
    assert!(facts.iter().any(|fact| fact.kind() == "TRAIT_DECLARATION"));
    assert!(facts.iter().any(|fact| fact.kind() == "TRAIT_IMPL"));
    assert!(facts.iter().any(|fact| fact.kind() == "INHERENT_IMPL"));
    assert!(facts.iter().any(|fact| fact.kind() == "ASYNC_FUNCTION"));
    assert!(
        facts
            .iter()
            .any(|fact| fact.kind() == "FAILURE_BEARING_SURFACE")
    );
    assert!(facts.iter().any(|fact| fact.kind() == "MACRO_DEFINITION"));
    assert!(facts.iter().any(|fact| fact.kind() == "MACRO_INVOCATION"));
    assert!(facts.iter().any(|fact| fact.kind() == "MACRO_EXPANSION"));
    assert!(
        projection
            .observations()
            .windows(2)
            .all(|pair| pair[0] <= pair[1])
    );
}

/// `T-AF-SOURCE-ARCHITECTURE-0001-R02-002`
/// Fortress requirement: AF-SOURCE-ARCHITECTURE-0001-R02
#[test]
fn valid_profile_resolves_exactly_one_primary_archetype() {
    let profiles = profile(
        "nominal",
        "nom",
        "fixture-adapter",
        "1.0.0",
        json!([archetype(
            "type_family",
            &["DECLARATIONS"],
            &["DECLARATIONS", "PUBLIC_INTERFACE", "IMPLEMENTATION"],
            &[]
        )]),
    );
    let evaluation = evaluate(
        &fixture_files("nom"),
        &profiles,
        "nominal",
        "nom",
        &[observation(
            "nom",
            SemanticRegion::Declarations,
            RegionCoverage::Observed,
            "decl:A",
        )],
        &[],
        &[],
        true,
        &["fixture-adapter"],
    );
    let artifact = &evaluation.model().artifacts()[0];
    assert_eq!(artifact.profile().status(), ArchetypeResolution::Resolved);
    assert_eq!(artifact.profile().archetype_id(), Some("type_family"));
    assert!(evaluation.findings().is_empty());
}

/// `T-AF-SOURCE-ARCHITECTURE-0001-R02-003`
/// Fortress requirement: AF-SOURCE-ARCHITECTURE-0001-R02
#[test]
fn archetype_missing_ambiguity_required_forbidden_and_unsupported_are_explicit() {
    let ambiguous_profiles = profile(
        "functional",
        "fun",
        "fixture-adapter",
        "1.0.0",
        json!([
            archetype("module", &["DECLARATIONS"], &["DECLARATIONS"], &[]),
            archetype("library", &["DECLARATIONS"], &["DECLARATIONS"], &[])
        ]),
    );
    let ambiguous = evaluate(
        &fixture_files("fun"),
        &ambiguous_profiles,
        "functional",
        "fun",
        &[observation(
            "fun",
            SemanticRegion::Declarations,
            RegionCoverage::Observed,
            "decl:many",
        )],
        &[],
        &[],
        true,
        &["fixture-adapter"],
    );
    assert_eq!(
        ambiguous.model().artifacts()[0].profile().status(),
        ArchetypeResolution::Ambiguous
    );
    assert_eq!(
        ambiguous.model().artifacts()[0]
            .profile()
            .candidate_archetypes()
            .len(),
        2
    );

    let strict = profile(
        "nominal",
        "nom",
        "fixture-adapter",
        "1.0.0",
        json!([archetype(
            "interface_surface",
            &["PUBLIC_INTERFACE"],
            &["PUBLIC_INTERFACE"],
            &["IMPLEMENTATION"]
        )]),
    );
    let missing = evaluate(
        &fixture_files("nom"),
        &strict,
        "nominal",
        "nom",
        &[
            observation(
                "nom",
                SemanticRegion::PublicInterface,
                RegionCoverage::Absent,
                "no-public",
            ),
            observation(
                "nom",
                SemanticRegion::Implementation,
                RegionCoverage::Observed,
                "implementation",
            ),
        ],
        &[],
        &[],
        true,
        &["fixture-adapter"],
    );
    let missing_kinds = kinds(&missing);
    assert!(missing_kinds.contains(&SourceFindingKind::SourceArchetypeMissing));
    assert!(missing_kinds.contains(&SourceFindingKind::SourceRequiredRegionMissing));
    assert!(missing_kinds.contains(&SourceFindingKind::SourceForbiddenRegionPresent));

    let unsupported = evaluate(
        &fixture_files("nom"),
        &strict,
        "nominal",
        "nom",
        &[observation(
            "nom",
            SemanticRegion::PublicInterface,
            RegionCoverage::Unsupported,
            "unsupported-public",
        )],
        &[],
        &[],
        true,
        &["fixture-adapter"],
    );
    assert!(kinds(&unsupported).contains(&SourceFindingKind::SourceObservationUnsupported));
}

/// `T-SOURCE-PROFILE-001-R01-001`
/// Fortress requirement: AF-SOURCE-ARCHITECTURE-0001-R02
#[test]
fn invalid_and_unavailable_profiles_never_receive_favorable_coverage() {
    let invalid = r#"{
      "$schema":"urn:fortress:schema:v1:source-profiles",
      "schema_version":1,
      "profiles":[],
      "unexpected":true
    }"#;
    assert!(SourceProfileRegistry::from_json_str(invalid).is_err());
    let profile_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../source_architecture/_data/go_command_profile.json");
    let commands = SourceProfileRegistry::from_json_str(
        &std::fs::read_to_string(profile_path).expect("command profile bytes"),
    )
    .expect("named command profile");
    let missing = evaluate(
        &fixture_files("go"),
        &commands,
        "go",
        "go",
        &[],
        &[],
        &[],
        true,
        &["fortress-core/go-source-profile-v1"],
    );
    let command = missing.model().artifacts()[0].profile();
    assert_eq!(command.profile_version(), Some("0.3.0"));
    assert_eq!(command.status(), ArchetypeResolution::ProfileUnsupported);
    let profiles = profile(
        "script",
        "scr",
        "missing-adapter",
        "1.0.0",
        json!([archetype(
            "script",
            &["IMPLEMENTATION"],
            &["IMPLEMENTATION"],
            &[]
        )]),
    );
    let evaluation = evaluate(
        &fixture_files("scr"),
        &profiles,
        "script",
        "scr",
        &[],
        &[],
        &[],
        true,
        &[],
    );
    assert_eq!(
        evaluation.model().artifacts()[0].profile().status(),
        ArchetypeResolution::ProfileUnsupported
    );
    assert!(kinds(&evaluation).contains(&SourceFindingKind::SourceProfileUnsupported));
}

/// `T-AF-SOURCE-ARCHITECTURE-0001-R03-001`
/// Fortress requirement: AF-SOURCE-ARCHITECTURE-0001-R03
#[test]
fn generated_source_is_code_and_requires_explicit_generator_provenance() {
    check_registered_generated_profiles();
    let profiles = profile(
        "nominal",
        "nom",
        "fixture-adapter",
        "1.0.0",
        json!([archetype("generated_type", &[], &[], &[])]),
    );
    let valid = evaluate(
        &fixture_files("nom"),
        &profiles,
        "nominal",
        "nom",
        &[],
        &[GeneratedSource::new(
            "_code/artifact.nom",
            Some("GEN-FIXTURE-0001".into()),
        )],
        &[],
        true,
        &["fixture-adapter"],
    );
    assert_eq!(
        valid.model().artifacts()[0].provenance().kind(),
        SourceProvenanceKind::Generated
    );
    assert_eq!(
        valid.model().artifacts()[0].provenance().generator(),
        Some("GEN-FIXTURE-0001")
    );
    let missing = evaluate(
        &fixture_files("nom"),
        &profiles,
        "nominal",
        "nom",
        &[],
        &[GeneratedSource::new("_code/artifact.nom", None)],
        &[],
        true,
        &["fixture-adapter"],
    );
    assert!(kinds(&missing).contains(&SourceFindingKind::SourceGeneratedProvenanceMissing));
}

/// `T-AF-SOURCE-ARCHITECTURE-0001-R03-002`
/// Fortress requirement: AF-SOURCE-ARCHITECTURE-0001-R03
#[test]
fn synthetic_functional_profile_allows_cohesive_multi_declaration_composition() {
    let profiles = profile(
        "functional",
        "fun",
        "fixture-adapter",
        "1.0.0",
        json!([archetype(
            "functional_module",
            &["DECLARATIONS", "IMPLEMENTATION"],
            &["DECLARATIONS", "IMPLEMENTATION", "FAILURE_SEMANTICS"],
            &[]
        )]),
    );
    let evaluation = evaluate(
        &fixture_files("fun"),
        &profiles,
        "functional",
        "fun",
        &[
            observation(
                "fun",
                SemanticRegion::Declarations,
                RegionCoverage::Observed,
                "decl:a",
            ),
            observation(
                "fun",
                SemanticRegion::Declarations,
                RegionCoverage::Observed,
                "decl:b",
            ),
            observation(
                "fun",
                SemanticRegion::Implementation,
                RegionCoverage::Observed,
                "impl",
            ),
        ],
        &[],
        &[],
        true,
        &["fixture-adapter"],
    );
    assert_eq!(
        evaluation.model().artifacts()[0].profile().status(),
        ArchetypeResolution::Resolved
    );
    assert!(evaluation.findings().is_empty());
}

/// `T-AF-SOURCE-ARCHITECTURE-0001-R03-003`
/// Fortress requirement: AF-SOURCE-ARCHITECTURE-0001-R03
#[test]
fn orchestration_profile_requires_no_universal_order_or_one_x_per_file() {
    let profiles = profile(
        "script",
        "scr",
        "fixture-adapter",
        "1.0.0",
        json!([archetype(
            "orchestration_script",
            &["IMPLEMENTATION"],
            &[
                "DEPENDENCIES",
                "DECLARATIONS",
                "IMPLEMENTATION",
                "FAILURE_SEMANTICS"
            ],
            &[]
        )]),
    );
    let observations = [
        observation(
            "scr",
            SemanticRegion::Implementation,
            RegionCoverage::Observed,
            "step:3",
        ),
        observation(
            "scr",
            SemanticRegion::Dependencies,
            RegionCoverage::Observed,
            "step:1",
        ),
        observation(
            "scr",
            SemanticRegion::Declarations,
            RegionCoverage::Observed,
            "step:2",
        ),
    ];
    let first = evaluate(
        &fixture_files("scr"),
        &profiles,
        "script",
        "scr",
        &observations,
        &[],
        &[],
        true,
        &["fixture-adapter"],
    );
    let reversed = observations.iter().cloned().rev().collect::<Vec<_>>();
    let second = evaluate(
        &fixture_files("scr"),
        &profiles,
        "script",
        "scr",
        &reversed,
        &[],
        &[],
        true,
        &["fixture-adapter"],
    );
    assert_eq!(
        first.model().to_canonical_json().expect("json"),
        second.model().to_canonical_json().expect("json")
    );
}

/// `T-SOURCE-ARTIFACT-001-R01-001`
/// Fortress requirement: AF-SOURCE-ARCHITECTURE-0001-R03
#[test]
fn responsibility_and_verification_authorities_remain_explicit() {
    let profiles = profile(
        "nominal",
        "nom",
        "fixture-adapter",
        "1.0.0",
        json!([archetype("type", &[], &[], &[])]),
    );
    let verification = [SourceVerificationRelationship::new(
        "_code/artifact.nom",
        "AF-FEATURE-0001",
        "AF-FEATURE-0001-R01",
        "T-AF-FEATURE-0001-R01-001",
    )];
    let evaluation = evaluate(
        &fixture_files("nom"),
        &profiles,
        "nominal",
        "nom",
        &[],
        &[],
        &verification,
        false,
        &["fixture-adapter"],
    );
    assert!(kinds(&evaluation).contains(&SourceFindingKind::SourceResponsibilityMissing));
    let verification_region = evaluation.model().artifacts()[0]
        .semantic_regions()
        .iter()
        .find(|region| region.region() == SemanticRegion::VerificationRelationships)
        .expect("verification region");
    assert_eq!(verification_region.coverage(), RegionCoverage::Observed);
}

/// `T-AF-SOURCE-ARCHITECTURE-0001-R04-001`
/// Fortress requirement: AF-SOURCE-ARCHITECTURE-0001-R04
#[test]
fn identical_inputs_are_byte_identical_and_profile_version_is_an_input() {
    let files = fixture_files("fun");
    let profiles_v1 = profile(
        "functional",
        "fun",
        "fixture-adapter",
        "1.0.0",
        json!([archetype("module", &[], &[], &[])]),
    );
    let profiles_v2 = profile(
        "functional",
        "fun",
        "fixture-adapter",
        "2.0.0",
        json!([archetype("module", &[], &[], &[])]),
    );
    let first = evaluate(
        &files,
        &profiles_v1,
        "functional",
        "fun",
        &[],
        &[],
        &[],
        true,
        &["fixture-adapter"],
    );
    let repeat = evaluate(
        &files,
        &profiles_v1,
        "functional",
        "fun",
        &[],
        &[],
        &[],
        true,
        &["fixture-adapter"],
    );
    let changed = evaluate(
        &files,
        &profiles_v2,
        "functional",
        "fun",
        &[],
        &[],
        &[],
        true,
        &["fixture-adapter"],
    );
    assert_eq!(
        first.model().to_canonical_json().expect("json"),
        repeat.model().to_canonical_json().expect("json")
    );
    assert_ne!(
        first.model().to_canonical_json().expect("json"),
        changed.model().to_canonical_json().expect("json")
    );
}

/// `T-AF-SOURCE-ARCHITECTURE-0001-R04-002`
/// Fortress requirement: AF-SOURCE-ARCHITECTURE-0001-R04
#[test]
fn projection_contains_stable_semantic_references_without_psm_graph_duplication() {
    let observation = [observation(
        "nom",
        SemanticRegion::Declarations,
        RegionCoverage::Observed,
        "symbol:sha256:abc",
    )];
    let evaluation = evaluate(
        &fixture_files("nom"),
        &SourceProfileRegistry::standard(),
        "nominal",
        "nom",
        &observation,
        &[],
        &[],
        true,
        &[],
    );
    let json = evaluation.model().to_canonical_json().expect("json");
    assert!(json.contains("symbol:sha256:abc"));
    assert!(json.contains("sha256:fixture-psm"));
    assert!(!json.contains("value_transfers"));
    assert!(!json.contains("call_topology"));
}

/// `T-AF-SOURCE-ARCHITECTURE-0001-R04-003`
/// Fortress requirement: AF-SOURCE-ARCHITECTURE-0001-R04
#[test]
fn live_fortress_inventory_is_complete_and_rust_profile_status_is_truthful() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let model = compile_repository_source_artifact_model(&root).expect("live model compiles");
    let expected = walk_code_files(&root);
    assert_eq!(model.artifacts().len(), expected.len());
    assert_eq!(
        model.summary().documented_responsibilities(),
        expected.len()
    );
    let python_without_profile = expected
        .iter()
        .filter(|path| {
            Path::new(path)
                .extension()
                .is_some_and(|extension| extension.eq_ignore_ascii_case("py"))
        })
        .count();
    let go_without_adapter = expected
        .iter()
        .filter(|path| {
            Path::new(path)
                .extension()
                .is_some_and(|extension| extension.eq_ignore_ascii_case("go"))
        })
        .count();
    assert_eq!(
        model.summary().profile_not_registered(),
        python_without_profile
    );
    assert_eq!(model.summary().findings(), 0);
    assert!(go_without_adapter > 0);
    for artifact in model.artifacts() {
        let status = match Path::new(artifact.path())
            .extension()
            .and_then(|extension| extension.to_str())
        {
            Some(extension) if extension.eq_ignore_ascii_case("rs") => {
                ArchetypeResolution::Resolved
            }
            Some(extension @ ("go" | "py")) => {
                let wire = serde_json::to_value(artifact).expect("source artifact");
                let language = if extension == "go" { "go" } else { "python" };
                assert_eq!(wire["language"], language, "{}", artifact.path());
                assert_eq!(
                    wire["language_authority"],
                    "fortress-core/source-extension-observation-v1",
                    "{}",
                    artifact.path()
                );
                if extension == "go" {
                    ArchetypeResolution::ProfileUnsupported
                } else {
                    ArchetypeResolution::ProfileNotRegistered
                }
            }
            _ => ArchetypeResolution::LanguageUnknown,
        };
        assert_eq!(artifact.profile().status(), status, "{}", artifact.path());
    }
}

fn walk_code_files(root: &Path) -> Vec<String> {
    fn visit(root: &Path, directory: &Path, files: &mut Vec<String>) {
        for entry in std::fs::read_dir(directory).expect("read directory") {
            let entry = entry.expect("directory entry");
            let path = entry.path();
            if path.is_dir() {
                if path.file_name().and_then(|value| value.to_str()) != Some(".git") {
                    visit(root, &path, files);
                }
            } else if path
                .parent()
                .and_then(Path::file_name)
                .and_then(|value| value.to_str())
                == Some("_code")
            {
                files.push(
                    path.strip_prefix(root)
                        .expect("relative")
                        .to_string_lossy()
                        .replace('\\', "/"),
                );
            }
        }
    }
    let mut files = Vec::new();
    visit(root, root, &mut files);
    files.sort();
    files
}

/// `T-AF-SOURCE-ARCHITECTURE-0001-R04-004`
/// Fortress requirement: AF-SOURCE-ARCHITECTURE-0001-R04
#[test]
fn ten_thousand_artifacts_remain_deterministic_and_lightweight() {
    let mut files = BTreeMap::from([
        ("README.md".into(), b"# Scale\n".to_vec()),
        ("contract.json".into(), contract("PF-SCALE", "Scale", true)),
        ("_docs/code_docs.md".into(), b"# Code\n".to_vec()),
    ]);
    for index in 0..10_000 {
        files.insert(
            format!("_code/artifact_{index:05}.rs"),
            format!("pub fn artifact_{index:05}() -> usize {{ {index} }}\n").into_bytes(),
        );
    }
    let ccg = fixture_ccg(&files);
    let artifacts = artifact_inputs(&files, &ccg);
    let languages = [LanguageAssignment::new(
        "rs",
        "rust",
        "fortress-core/rust-source-profile-v1",
    )];
    let rust = observe_rust_source_profile(&files, &artifacts, &[]).expect("Rust scale profile");
    let adapters = ["fortress-core/rust-source-profile-v1".to_owned()]
        .into_iter()
        .collect::<BTreeSet<_>>();
    let compile = || {
        evaluate_source_architecture(&SourceArchitectureInput {
            project_id: Some("PF-SCALE"),
            source_identity: "sha256:scale",
            artifacts: &artifacts,
            project_model_authority: "fixture-project-model",
            files: &files,
            responsibilities: &[],
            profiles: &SourceProfileRegistry::standard(),
            languages: &languages,
            observations: rust.observations(),
            archetype_observations: rust.archetypes(),
            profile_facts: rust.facts(),
            generated_sources: &[],
            verification_relationships: &[],
            available_adapters: &adapters,
            available_adapters_by_path: &BTreeMap::new(),
            psm_digest: None,
            standard_edition: EDITION,
        })
        .expect("scale model")
    };
    let first = compile();
    let second = compile();
    assert_eq!(first.model().artifacts().len(), 10_000);
    assert!(first.model().artifacts().iter().all(|artifact| {
        artifact.profile().status() == ArchetypeResolution::Resolved
            && artifact.profile().archetype_id() == Some("RUST_MODULE")
    }));
    assert_eq!(
        first.model().to_canonical_json().expect("json"),
        second.model().to_canonical_json().expect("json")
    );
    let value: Value = serde_json::from_str(&first.model().to_canonical_json().expect("json"))
        .expect("valid JSON");
    assert_eq!(value["$schema"], SOURCE_ARTIFACT_MODEL_SCHEMA);
    assert!(value.get("bodies").is_none());
}

/// `T-AF-SOURCE-ARCHITECTURE-0001-R02-007`
/// Fortress requirement: AF-SOURCE-ARCHITECTURE-0001-R02
#[test]
fn exact_language_assignments_resist_shared_suffix_conflict_and_source_drift() {
    check_registered_language_conflicts();
    check_go_command_selection();
    let mut files = fixture_files("h");
    let path = "_code/artifact.h";
    files.insert(
        path.to_owned(),
        b"#ifdef __cplusplus\nextern \"C\" int read_count(void);\n#else\nint read_count(void);\n#endif\n"
            .to_vec(),
    );
    let ccg = fixture_ccg(&files);
    let artifacts = artifact_inputs(&files, &ccg);
    let profiles = SourceProfileRegistry::standard();
    let declaration = observation(
        "h",
        SemanticRegion::Declarations,
        RegionCoverage::Observed,
        "native:read_count",
    );
    let compile = |files: &BTreeMap<String, Vec<u8>>, languages: &[LanguageAssignment]| {
        let output = evaluate_source_architecture(&SourceArchitectureInput {
            project_id: Some("PF-SOURCE-FIXTURE"),
            source_identity: "sha256:fixture-source",
            artifacts: &artifacts,
            project_model_authority: "fixture-project-model",
            files,
            responsibilities: &[],
            profiles: &profiles,
            languages,
            observations: std::slice::from_ref(&declaration),
            archetype_observations: &[],
            profile_facts: &BTreeMap::new(),
            generated_sources: &[],
            verification_relationships: &[],
            available_adapters: &BTreeSet::new(),
            available_adapters_by_path: &BTreeMap::new(),
            psm_digest: None,
            standard_edition: EDITION,
        })
        .expect("language observation remains inspectable");
        assert!(output.findings().is_empty());
        serde_json::to_value(&output.model().artifacts()[0]).expect("artifact JSON")
    };
    let suffix = LanguageAssignment::new("h", "c", "suffix-observer");
    // Independently computed SHA-256 of the exact fixture byte string.
    let digest = "sha256:375163af6351ca5f1ba93f58ae44a6a011caa6e4bf3af9b3b29d8462dbe40604";
    let header = LanguageAssignment::for_source(path, digest, "cpp", "compile-context");
    let exact = compile(&files, &[header.clone(), suffix.clone(), header.clone()]);
    assert_eq!(exact["language"], "cpp");
    assert_eq!(exact["language_authority"], "compile-context");
    assert_eq!(exact["profile"]["status"], "PROFILE_NOT_REGISTERED");
    assert_eq!(
        exact["structural_observations"],
        json!(["native:read_count"])
    );

    let conflicting = LanguageAssignment::for_source(path, digest, "c", "compile-context");
    let ambiguous = compile(&files, &[header.clone(), conflicting.clone()]);
    assert_eq!(ambiguous, compile(&files, &[conflicting, header.clone()]));
    assert!(ambiguous["language"].is_null());
    assert_eq!(ambiguous["structural_observations"], json!([]));
    assert_eq!(ambiguous["profile"]["status"], "LANGUAGE_UNKNOWN");
    assert_eq!(
        ambiguous["profile"]["coverage_limitations"],
        json!([
            "language-specific archetype classification is not registered",
            "Conflicting language assignments for this source artifact."
        ])
    );

    files.insert(path.to_owned(), b"/* changed */\n".to_vec());
    let stale = compile(&files, &[suffix, header]);
    assert!(stale["language"].is_null());
    assert_eq!(stale["structural_observations"], json!([]));
    assert_eq!(stale["profile"]["status"], "LANGUAGE_UNKNOWN");
    assert_eq!(
        stale["profile"]["coverage_limitations"],
        json!([
            "language-specific archetype classification is not registered",
            "A language assignment is stale or its source bytes are unavailable."
        ])
    );
}

fn check_registered_generated_profiles() {
    let profiles = SourceProfileRegistry::standard();
    for (extension, language, expected, source) in [
        ("rs", "rust", "RUST_GENERATED_SOURCE", "pub struct Gate;"),
        (
            "go",
            "go",
            "GO_PACKAGE_SOURCE",
            "// Code generated by inventory. DO NOT EDIT.\npackage bridge\ntype Gate struct{}",
        ),
    ] {
        let mut files = fixture_files(extension);
        let path = format!("_code/artifact.{extension}");
        files.insert(path.clone(), source.as_bytes().to_vec());
        let adapter = format!("fortress-core/{language}-source-profile-v1");
        let declaration = observation(
            extension,
            SemanticRegion::Declarations,
            RegionCoverage::Observed,
            "generated:Gate",
        );
        // A comment alone is not a trusted generator record. The native
        // adapter may supply a marker with no authenticated generator.
        let check = |records: &[GeneratedSource]| {
            evaluate(
                &files,
                &profiles,
                language,
                extension,
                std::slice::from_ref(&declaration),
                records,
                &[],
                true,
                &[&adapter],
            )
        };
        let unmarked = check(&[]);
        assert_ne!(
            unmarked.model().artifacts()[0].provenance().kind(),
            SourceProvenanceKind::Generated
        );
        let marked = check(&[GeneratedSource::new(path.clone(), None)]);
        let incomplete = &marked.model().artifacts()[0];
        assert_eq!(
            incomplete.provenance().kind(),
            SourceProvenanceKind::Generated
        );
        assert!(incomplete.provenance().generator().is_none());
        assert!(kinds(&marked).contains(&SourceFindingKind::SourceGeneratedProvenanceMissing));
        let record = |id: &str| GeneratedSource::new(path.clone(), Some(id.into()));
        let one = record("GEN-FIXTURE-0001");
        let two = record("GEN-FIXTURE-0002");
        let unattributed = GeneratedSource::new(path.clone(), None);
        for records in [
            vec![one.clone(), two.clone(), one.clone()],
            vec![two, one.clone(), unattributed.clone()],
            vec![record("  ")],
        ] {
            let ambiguous = check(&records);
            assert!(
                ambiguous.model().artifacts()[0]
                    .provenance()
                    .generator()
                    .is_none()
            );
            assert!(
                kinds(&ambiguous).contains(&SourceFindingKind::SourceGeneratedProvenanceMissing)
            );
        }
        let result = check(std::slice::from_ref(&one));
        assert_eq!(
            result.model(),
            check(&[one.clone(), unattributed, one]).model()
        );
        let artifact = &result.model().artifacts()[0];
        assert_eq!(
            artifact.provenance().kind(),
            SourceProvenanceKind::Generated
        );
        assert_eq!(artifact.provenance().generator(), Some("GEN-FIXTURE-0001"));
        assert_eq!(artifact.profile().archetype_id(), Some(expected));
    }
}

fn check_registered_language_conflicts() {
    for (extension, source) in [
        ("go", "package bridge\ntype Gate struct{}"),
        ("rs", "pub struct Gate;"),
    ] {
        let mut files = fixture_files(extension);
        let path = format!("_code/artifact.{extension}");
        files.insert(path.clone(), source.as_bytes().to_vec());
        let artifacts = artifact_inputs(&files, &fixture_ccg(&files));
        let digest = fortress_core::portable::digest(source.as_bytes());
        let mut languages = ["go", "rust"]
            .map(|lang| LanguageAssignment::for_source(&path, &digest, lang, "native"));
        for _ in 0..2 {
            let evaluation = evaluate_source_architecture(&SourceArchitectureInput {
                project_id: Some("PF-SOURCE-FIXTURE"),
                source_identity: "sha256:fixture-source",
                project_model_authority: "fixture-project-model",
                artifacts: &artifacts,
                files: &files,
                responsibilities: &[],
                profiles: &SourceProfileRegistry::standard(),
                languages: &languages,
                observations: &[],
                archetype_observations: &[],
                profile_facts: &BTreeMap::new(),
                generated_sources: &[],
                verification_relationships: &[],
                available_adapters: &BTreeSet::new(),
                available_adapters_by_path: &BTreeMap::new(),
                psm_digest: None,
                standard_edition: EDITION,
            })
            .unwrap();
            let profile = evaluation.model().artifacts()[0].profile();
            assert_eq!(profile.status(), ArchetypeResolution::LanguageUnknown);
            assert!(profile.archetype_id().is_none());
            let value = serde_json::to_value(profile).unwrap();
            assert!(
                value["coverage_limitations"]
                    .as_array()
                    .unwrap()
                    .contains(&json!(
                        "Conflicting language assignments for this source artifact."
                    ))
            );
            languages.reverse();
        }
    }
}

fn check_go_command_selection() {
    let mut files = fixture_files("go");
    let path = "_code/artifact.go";
    files.insert(path.into(), b"package main\nfunc main() {}\n".to_vec());
    let artifacts = artifact_inputs(&files, &fixture_ccg(&files));
    let command = "fortress-core/go-named-command-v1";
    let workspace = "fortress-core/go-source-profile-v1";
    let current = "1.0.0-draft.3";
    let compile = |edition: &str, selected: &str, adapters: &[&str]| {
        let result = evaluate_source_architecture(&SourceArchitectureInput {
            project_id: Some("PF-SOURCE-FIXTURE"),
            source_identity: "sha256:fixture-source",
            project_model_authority: "fixture-project-model",
            artifacts: &artifacts,
            files: &files,
            responsibilities: &[],
            profiles: &SourceProfileRegistry::standard(),
            languages: &[LanguageAssignment::new("go", "go", "native")],
            observations: &[observation(
                "go",
                SemanticRegion::Declarations,
                RegionCoverage::Observed,
                "command:main",
            )],
            archetype_observations: &[],
            profile_facts: &BTreeMap::new(),
            generated_sources: &[],
            verification_relationships: &[],
            available_adapters: &BTreeSet::new(),
            available_adapters_by_path: &BTreeMap::from([(
                selected.to_owned(),
                adapters.iter().map(|v| (*v).to_owned()).collect(),
            )]),
            psm_digest: None,
            standard_edition: edition,
        })
        .expect("command selection");
        result.model().artifacts()[0].profile().clone()
    };
    assert_eq!(
        compile("1.0.0-draft.5", path, &[command]).archetype_id(),
        Some("GO_COMMAND_SOURCE")
    );
    let ci = compile("1.0.0-draft.6", path, &[command]);
    assert_eq!(ci.profile_version(), Some("0.3.0"));
    assert_eq!(ci.archetype_id(), Some("GO_COMMAND_SOURCE"));
    let content = "1.0.0-draft.4";
    assert_eq!(
        compile(content, path, &[command]).archetype_id(),
        Some("GO_COMMAND_SOURCE")
    );
    assert_eq!(
        compile(content, path, &[workspace]).profile_version(),
        Some("0.2.0")
    );
    let selected = compile(current, path, &[command]);
    assert_eq!(selected.profile_version(), Some("0.3.0"));
    assert_eq!(selected.archetype_id(), Some("GO_COMMAND_SOURCE"));
    assert_eq!(
        compile(current, path, &[workspace]).profile_version(),
        Some("0.2.0")
    );
    for refused in [
        compile("1.0.0-draft.2", path, &[command]),
        compile("1.0.0-draft.7", path, &[command]),
        compile("1.0.0-draft.999", path, &[command]),
        compile("1.0.0-draft.6", path, &[workspace, command]),
        compile(content, path, &[workspace, command]),
        compile(current, "_code/other.go", &[command]),
        compile(current, path, &[workspace, command]),
    ] {
        assert_eq!(refused.status(), ArchetypeResolution::ProfileUnsupported);
    }
}
