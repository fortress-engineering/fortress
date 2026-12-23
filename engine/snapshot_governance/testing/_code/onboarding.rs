//! Reviewed native adoption and strict canonical adoption conformance.
use fortress_core::audit::audit_repository;
use fortress_core::bootstrap::{
    OnboardingMode, OnboardingOptions, OnboardingProposal, apply_repository_onboarding,
    discover_repository_onboarding, review_onboarding_baseline,
};
use fortress_core::evaluation::RuleExecutionState;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT: AtomicU64 = AtomicU64::new(0);

/// `T-AF-SNAPSHOT-GOVERNANCE-0001-R23-030`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R23
#[test]
fn initial_readme_is_creation_only_and_does_not_complete_authored_intent() {
    use fortress_core::bootstrap::OnboardingAuthorityFile;
    use fortress_core::contract_coherency::ModuleContract;
    use fortress_core::documentation::documentation_operations;
    let contract: ModuleContract = serde_json::from_value(serde_json::json!({
        "$schema":"urn:fortress:schema:v8:module-contract","schema_version":8,
        "id":"PF-ADOPTION-FIXTURE","display_name":"Adoption Fixture",
        "ecosystem":{"repository_grammar":1,"standard":{"id":"STD-FORTRESS-ENGINEERING","edition":"1.0.0-draft.5"}},
        "provides":[],"requires":[],"relationships":[],"constraints":[],"guarantees":[],
        "features":[],"behavior":[],"file_responsibilities":{"value.rs":"Return the stored value."}
    })).unwrap();
    let options = Fixture::options()
        .with_mode(OnboardingMode::Canonical)
        .with_authority_files(vec![OnboardingAuthorityFile {
            path: "contract.json".into(),
            content: contract.to_canonical_json().unwrap(),
        }]);
    let fixture = Fixture::new(&[("_code/value.rs", "pub fn value() -> u8 { 7 }\n")]);
    let before = fixture.files();
    let proposal = discover_repository_onboarding(&fixture.root, &options).unwrap();
    assert_eq!(fixture.files(), before);
    assert!(
        proposal.is_ready(),
        "{}",
        json(&proposal)["unresolved_choices"]
    );
    let expected = "# Adoption Fixture\n\n## Purpose\n\nNo comment.\n\n## Responsibility\n\nNo comment.\n\n## Scope\n\n### Includes\n\nNo comment.\n\n### Excludes\n\nNo comment.\n";
    let pending = |v: &Value| {
        v["predicted_findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| {
                f["violation_discriminator"]
                    .as_str()
                    .is_some_and(|id| id.starts_with("README_EXPLANATION_UNAVAILABLE:"))
            })
            .count()
    };
    assert_eq!(pending(&json(&proposal)), 4);
    let applied =
        serde_json::to_value(apply_repository_onboarding(&fixture.root, &proposal).unwrap())
            .unwrap();
    assert_eq!(
        applied["inspection"]["outstanding_readme_explanations"]
            .as_array()
            .unwrap()
            .len(),
        4
    );
    assert_eq!(applied["certification"], "NOT_ESTABLISHED");
    let path = fixture.root.join("README.md");
    assert_eq!(fs::read(&path).unwrap(), expected.as_bytes());
    assert_eq!(
        audit_repository(&fixture.root)
            .unwrap()
            .findings()
            .iter()
            .filter(|f| f.rule_id() == "REPO-DOCS-001")
            .count(),
        4
    );
    assert!(
        documentation_operations(&fixture.files())
            .unwrap()
            .is_empty()
    );
    let authored = expected.replace(
        "No comment.",
        "Explain the reviewed scope of the value provider.",
    );
    fs::write(&path, &authored).unwrap();
    assert!(
        documentation_operations(&fixture.files())
            .unwrap()
            .is_empty()
    );
    assert_eq!(fs::read(&path).unwrap(), authored.as_bytes());
    let existing = Fixture::new(&[
        ("_code/value.rs", "pub fn value() -> u8 { 7 }\n"),
        ("README.md", &authored),
    ]);
    let preserved = discover_repository_onboarding(&existing.root, &options).unwrap();
    assert!(
        preserved.is_ready(),
        "{}",
        json(&preserved)["unresolved_choices"]
    );
    assert_eq!(pending(&json(&preserved)), 0);
    apply_repository_onboarding(&existing.root, &preserved).unwrap();
    assert_eq!(
        fs::read(existing.root.join("README.md")).unwrap(),
        authored.as_bytes()
    );
}
/// `T-AF-SNAPSHOT-GOVERNANCE-0001-R23-031`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R23
#[test]
fn automatic_discovery_moves_standalone_rust_and_rechecks_physical_authority() {
    use fortress_core::bootstrap::{CanonicalDiscovery, discover_canonical_migration};
    let source = "pub fn value() -> u8 { 7 }\n";
    let fixture = Fixture::new(&[("src/value.rs", source)]);
    let before = fixture.files();
    let CanonicalDiscovery::Proposed(plan) = discover_canonical_migration(&fixture.root).unwrap()
    else {
        panic!("expected initial plan")
    };
    assert!(plan.is_ready(), "{}", json(&plan)["unresolved_choices"]);
    assert_eq!(fixture.files(), before);
    apply_repository_onboarding(&fixture.root, &plan).unwrap();
    assert_eq!(
        fs::read(fixture.root.join("_code/value.rs")).unwrap(),
        source.as_bytes()
    );
    assert!(!fixture.root.join("src/value.rs").exists());
    let after = fixture.files();
    let CanonicalDiscovery::Unchanged(result) =
        discover_canonical_migration(&fixture.root).unwrap()
    else {
        panic!("expected structural repeat")
    };
    assert_eq!(result["operations"], serde_json::json!([]));
    assert_eq!(
        result["outstanding_readme_explanations"]
            .as_array()
            .unwrap()
            .len(),
        4
    );
    assert_eq!(fixture.files(), after);
    fs::write(fixture.root.join("unfiled.rs"), source).unwrap();
    assert!(discover_canonical_migration(&fixture.root).is_err());
    let native = Fixture::new(&[("value.rs", source)]);
    let proposal = discover_repository_onboarding(&native.root, &Fixture::options()).unwrap();
    apply_repository_onboarding(&native.root, &proposal).unwrap();
    assert!(discover_canonical_migration(&native.root).is_err());
    for code in [
        "mod sibling;",
        "const FILE: &str = file!();",
        "fn malformed(",
    ] {
        let unsupported = Fixture::new(&[("value.rs", code)]);
        let before = unsupported.files();
        assert!(discover_canonical_migration(&unsupported.root).is_err());
        assert_eq!(unsupported.files(), before);
    }
}

/// `T-AF-SNAPSHOT-GOVERNANCE-0001-R23-032`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R23
#[test]
fn automatic_documentary_relocation_validates_references_on_both_trees() {
    use fortress_core::bootstrap::{CanonicalDiscovery, discover_canonical_migration};
    let start = "# Start\n\nRead the [usage notes](usage.md#usage).\n";
    let usage = "# Usage\n\nKeep the guide locally.\n";
    let fixture = Fixture::new(&[("docs/start.md", start), ("docs/usage.md", usage)]);
    let before = fixture.files();
    let CanonicalDiscovery::Proposed(proposal) =
        discover_canonical_migration(&fixture.root).unwrap()
    else {
        panic!("expected plan")
    };
    assert!(
        proposal.is_ready(),
        "{}",
        json(&proposal)["unresolved_choices"]
    );
    assert_eq!(before, fixture.files());
    apply_repository_onboarding(&fixture.root, &proposal).unwrap();
    let after = fixture.files();
    assert_eq!(after["_data/document/start.md"], start.as_bytes());
    assert_eq!(after["_data/document/usage.md"], usage.as_bytes());
    assert!(!after.contains_key("docs/start.md"));
    assert!(!after.contains_key("docs/usage.md"));
    assert!(matches!(
        discover_canonical_migration(&fixture.root).unwrap(),
        CanonicalDiscovery::Unchanged(_)
    ));
    assert_eq!(fixture.files(), after);
    let guide =
        "# Home\n\n[First](guides/index.md#usage) and [second](reference/index.md#usage).\n";
    let sections = Fixture::new(&[
        ("manual/home.md", guide),
        ("manual/guides/index.md", usage),
        (
            "manual/reference/index.md",
            "# Usage\n\nReference details.\n",
        ),
    ]);
    let original = sections.files();
    let CanonicalDiscovery::Proposed(plan) = discover_canonical_migration(&sections.root).unwrap()
    else {
        panic!("sections")
    };
    assert!(plan.is_ready(), "{:?}", json(&plan)["unresolved_choices"]);
    assert_eq!(original, sections.files());
    apply_repository_onboarding(&sections.root, &plan).unwrap();
    let published = sections.files();
    for (path, bytes) in original {
        let suffix = path.strip_prefix("manual/").unwrap();
        assert_eq!(published[&format!("_data/document/{suffix}")], bytes);
        assert!(!published.contains_key(&path));
    }
    assert!(matches!(
        discover_canonical_migration(&sections.root).unwrap(),
        CanonicalDiscovery::Unchanged(_)
    ));
    assert_eq!(sections.files(), published);
    let repeated_names = Fixture::new(&[("docs/usage.md", usage), ("other/usage.md", usage)]);
    let CanonicalDiscovery::Proposed(duplicate_plan) =
        discover_canonical_migration(&repeated_names.root).unwrap()
    else {
        panic!("two distinct sections")
    };
    assert!(
        duplicate_plan.is_ready(),
        "{:?}",
        json(&duplicate_plan)["unresolved_choices"]
    );
    apply_repository_onboarding(&repeated_names.root, &duplicate_plan).unwrap();
    for section in ["docs", "other"] {
        assert_eq!(
            repeated_names.files()[&format!("_data/document/{section}/usage.md")],
            usage.as_bytes()
        );
    }
    assert!(matches!(
        discover_canonical_migration(&repeated_names.root).unwrap(),
        CanonicalDiscovery::Unchanged(_)
    ));
    for pair in [
        [
            ("docs/start.md", start),
            ("docs/usage.md", "# Other\n\nChanged anchor.\n"),
        ],
        [("docs/start.md", start), ("other/usage.md", usage)],
        [("docs/usage.md", usage), ("other/usage.md", start)],
        [
            ("docs/usage.md", usage),
            ("README.md", "# Guide\n\nRead [usage](docs/usage.md).\n"),
        ],
    ] {
        let invalid = Fixture::new(&pair);
        let before = invalid.files();
        assert!(discover_canonical_migration(&invalid.root).is_err());
        assert_eq!(before, invalid.files());
    }
}

/// `T-AF-SNAPSHOT-GOVERNANCE-0001-R23-033`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R23
#[test]
fn automatic_rust_relocation_requires_a_closed_direct_module_graph() {
    use fortress_core::bootstrap::{CanonicalDiscovery, discover_canonical_migration};
    let main = "mod score; use score::value; fn main() { let _ = value(); }\n";
    let score = "pub fn value() -> u8 { 7 }\n";
    let fixture = Fixture::new(&[("src/main.rs", main), ("src/score.rs", score)]);
    let before = fixture.files();
    let CanonicalDiscovery::Proposed(proposal) =
        discover_canonical_migration(&fixture.root).unwrap()
    else {
        panic!("expected plan")
    };
    assert!(
        proposal.is_ready(),
        "{}",
        json(&proposal)["unresolved_choices"]
    );
    assert_eq!(before, fixture.files());
    apply_repository_onboarding(&fixture.root, &proposal).unwrap();
    let after = fixture.files();
    assert_eq!(after["_code/main.rs"], main.as_bytes());
    assert_eq!(after["_code/score.rs"], score.as_bytes());
    assert!(!after.contains_key("src/main.rs"));
    assert!(!after.contains_key("src/score.rs"));
    assert!(matches!(
        discover_canonical_migration(&fixture.root).unwrap(),
        CanonicalDiscovery::Unchanged(_)
    ));
    assert_eq!(fixture.files(), after);
    let oversized = format!("fn main() {{ {} }}", " ".repeat(4 * 1024 * 1024));
    let oversized = Fixture::new(&[("main.rs", &oversized)]);
    let failure = discover_canonical_migration(&oversized.root).unwrap_err();
    assert!(failure.to_string().contains("RESOURCE_LIMIT"), "{failure}");
    assert!(!oversized.root.join("_code").exists());
    for pair in [
        [("main.rs", main), ("other/score.rs", score)],
        [("main.rs", "mod score; mod score;"), ("score.rs", score)],
        [("main.rs", "mod score;"), ("score.rs", "mod main;")],
        [("main.rs", "fn main() {}"), ("score.rs", score)],
        [("main.rs", "mod inner { mod score; }"), ("score.rs", score)],
        [
            ("main.rs", "#[path = \"score.rs\"] mod model;"),
            ("score.rs", score),
        ],
    ] {
        let invalid = Fixture::new(&pair);
        let before = invalid.files();
        assert!(discover_canonical_migration(&invalid.root).is_err());
        assert_eq!(before, invalid.files());
    }
}

/// `T-AF-SNAPSHOT-GOVERNANCE-0001-R23-034`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R23
#[test]
fn automatic_migration_retains_existing_authored_guide_and_reports_missing_sections() {
    use fortress_core::bootstrap::{CanonicalDiscovery, discover_canonical_migration};
    let guide = "# River archive\r\n\r\n## Getting started\r\n\r\nUse the sampling guide during field work.\r\n";
    let source = "pub fn sample()->u8 {7}\n";
    let fixture = Fixture::new(&[("src/sample.rs", source), ("README.md", guide)]);
    let CanonicalDiscovery::Proposed(proposal) =
        discover_canonical_migration(&fixture.root).unwrap()
    else {
        panic!("expected plan")
    };
    assert!(
        proposal.is_ready(),
        "{}",
        json(&proposal)["unresolved_choices"]
    );
    let result =
        serde_json::to_value(apply_repository_onboarding(&fixture.root, &proposal).unwrap())
            .unwrap();
    let outstanding = &result["inspection"]["outstanding_readme_structure"];
    assert!(!outstanding.as_array().unwrap().is_empty());
    assert_eq!(result["certification"], "NOT_ESTABLISHED");
    assert_eq!(fixture.files()["README.md"], guide.as_bytes());
    let CanonicalDiscovery::Unchanged(repeated) =
        discover_canonical_migration(&fixture.root).unwrap()
    else {
        panic!("expected repeat")
    };
    assert_eq!(
        repeated["outstanding_readme_structure"]
            .as_array()
            .unwrap()
            .len(),
        outstanding.as_array().unwrap().len()
    );
    assert_eq!(repeated["operations"], serde_json::json!([]));
    let files = fixture.files();
    assert!(fortress_core::documentation::review_readmes(&files, &files, None).is_err());
    assert_eq!(files["README.md"], guide.as_bytes());
    let links = Fixture::new(&[
        ("sample.rs", source),
        ("README.md", "# River archive\n\nSee [source](sample.rs).\n"),
    ]);
    let before = links.files();
    let CanonicalDiscovery::Proposed(broken) = discover_canonical_migration(&links.root).unwrap()
    else {
        panic!("expected review")
    };
    assert!(!broken.is_ready());
    assert!(apply_repository_onboarding(&links.root, &broken).is_err());
    assert_eq!(links.files(), before);
}

/// `T-AF-SNAPSHOT-GOVERNANCE-0001-R23-035`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R23
#[test]
fn automatic_go_relocation_keeps_package_and_manifest_together() {
    use fortress_core::bootstrap::{CanonicalDiscovery, discover_canonical_migration};
    let manifest = "module example.com/calculation\n\ngo 1.22\n";
    let main = "package main\nfunc main() { _ = score(3) }\n";
    let value = "/* License retained. */\npackage /* package note */ main\nfunc score(x int) int { return 7*x+5 }\n";
    let fixture = Fixture::new(&[("go.mod", manifest), ("main.go", main), ("value.go", value)]);
    let before = fixture.files();
    let CanonicalDiscovery::Proposed(proposal) =
        discover_canonical_migration(&fixture.root).unwrap()
    else {
        panic!("expected plan")
    };
    assert!(
        proposal.is_ready(),
        "{}",
        json(&proposal)["unresolved_choices"]
    );
    assert_eq!(before, fixture.files());
    apply_repository_onboarding(&fixture.root, &proposal).unwrap();
    let after = fixture.files();
    let (distribution, report) =
        fortress_core::bootstrap::canonical_go_distribution(&fixture.root, proposal.digest())
            .unwrap();
    assert_eq!(distribution.files(), &before);
    assert_eq!(report["matches_original"], true);
    assert_eq!(fixture.files(), after);

    let pair =
        fortress_core::bootstrap::reviewed_go_sources(&fixture.root, proposal.digest()).unwrap();
    assert_eq!(pair.0.files(), &before);
    let records = after
        .keys()
        .filter(|path| !pair.1.files().contains_key(*path))
        .collect::<Vec<_>>();
    assert_eq!(records.len(), 2);
    assert!(records[0].starts_with("__fortress/proposals/onboarding/"));
    assert!(records[1].starts_with("__fortress/records/migrations/"));
    for (path, bytes) in pair.1.files() {
        assert_eq!(bytes, &after[path]);
    }
    assert!(fortress_core::bootstrap::reviewed_go_sources(&fixture.root, "../proposal").is_err());
    for (path, bytes) in before {
        assert_eq!(after[&format!("_code/{path}")], bytes);
        assert!(!after.contains_key(&path));
    }
    let CanonicalDiscovery::Unchanged(repeated) =
        discover_canonical_migration(&fixture.root).unwrap()
    else {
        panic!("expected repeat")
    };
    assert_eq!(repeated["operations"], serde_json::json!([]));
    assert_eq!(fixture.files(), after);
    std::fs::write(fixture.root.join("_code/value.go"), "package main").unwrap();
    assert!(
        fortress_core::bootstrap::reviewed_go_sources(&fixture.root, proposal.digest()).is_err()
    );
    std::fs::write(fixture.root.join("_code/value.go"), value).unwrap();
    let changed = value.replace("7*x+5", "8*x+5");
    std::fs::write(fixture.root.join("_code/value.go"), &changed).unwrap();
    let (updated, changed_report) =
        fortress_core::bootstrap::canonical_go_distribution(&fixture.root, proposal.digest())
            .unwrap();
    assert_eq!(updated.files()["value.go"], changed.as_bytes());
    assert_ne!(updated.digest(), distribution.digest());
    assert_eq!(changed_report["matches_original"], false);
    std::fs::write(fixture.root.join("_code/value.go"), value).unwrap();
    std::fs::write(
        fixture.root.join("_code/go.mod"),
        "module example.net/different\n",
    )
    .unwrap();
    assert!(
        fortress_core::bootstrap::canonical_go_distribution(&fixture.root, proposal.digest())
            .is_err()
    );
    std::fs::write(fixture.root.join("_code/go.mod"), manifest).unwrap();
    for (path, source) in [
        ("wrong.go", "package other\n"),
        ("wrong_test.go", "package other_test\n"),
        (
            "wrong.go",
            "package main\nfunc score() int { return 17 + }\n",
        ),
        ("wrong.go", "package main\npackage main\n"),
        ("wrong.go", "package main\nscore := 17\n"),
        (
            "wrong.go",
            "package main\nfunc score() {}\nimport \"fmt\"\n",
        ),
        ("wrong.go", "not Go\n"),
        ("wrong.go", "package main\nfunc X("),
        ("wrong.go", "package main\nvar x=\"truncated"),
        ("wrong.go", "package main\n/*"),
    ] {
        let invalid = Fixture::new(&[("go.mod", manifest), ("main.go", main), (path, source)]);
        let before = invalid.files();
        assert!(discover_canonical_migration(&invalid.root).is_err());
        assert_eq!(invalid.files(), before);
    }
    for pair in [
        [("go.mod", manifest), ("other/main.go", main)],
        [
            ("go.mod", manifest),
            (
                "main.go",
                "//go:build linux\npackage main\nfunc main() {}\n",
            ),
        ],
        [
            (
                "go.mod",
                "module example.com/p\ngo 1.22\nreplace x => ../x\n",
            ),
            ("main.go", main),
        ],
        [("go.mod", manifest), ("go.work", "go 1.22\n")],
    ] {
        let invalid = Fixture::new(&pair);
        let before = invalid.files();
        assert!(discover_canonical_migration(&invalid.root).is_err());
        assert_eq!(before, invalid.files());
    }
}

/// `T-AF-SNAPSHOT-GOVERNANCE-0001-R23-040`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R23
#[test]
fn automatic_python_resolves_transitive_and_shared_siblings_without_guessing_a_root() {
    use fortress_core::bootstrap::{CanonicalDiscovery, discover_canonical_migration};
    let shared = (
        "shared.py",
        "def twice(x):\n    return x * 2\n\ndef inc(x):\n    return x + 1\n",
    );
    let left = (
        "left.py",
        "from shared import twice\nfrom shared import inc\ndef a(x):\n    return twice(x) + inc(x)\n",
    );
    let right = (
        "right.py",
        "from shared import inc\ndef b(x):\n    return inc(x) * 3\n",
    );
    let root = (
        "top.py",
        "from left import a\nfrom right import b\ndef score(x):\n    return a(x) + b(x)\n",
    );
    let fixture = Fixture::new(&[right, shared, root, left]);
    let before = fixture.files();
    let CanonicalDiscovery::Proposed(plan) = discover_canonical_migration(&fixture.root).unwrap()
    else {
        panic!("expected graph")
    };
    assert!(plan.is_ready(), "{:?}", json(&plan)["unresolved_choices"]);
    assert_eq!(before, fixture.files());
    apply_repository_onboarding(&fixture.root, &plan).unwrap();
    let after = fixture.files();
    for (path, bytes) in before {
        assert!(!after.contains_key(&path));
        assert_eq!(after[&format!("_code/{path}")], bytes);
    }
    let CanonicalDiscovery::Unchanged(result) =
        discover_canonical_migration(&fixture.root).unwrap()
    else {
        panic!("unexpected edit")
    };
    assert_eq!(result["operations"], serde_json::json!([]));
    assert_eq!(after, fixture.files());
    let cycle = (
        "shared.py",
        "from right import b\ndef inc(x):\n    return b(x)\n\ndef twice(x):\n    return x * 2\n",
    );
    for invalid in [
        vec![shared, left, right],
        vec![root, left, right, cycle],
        vec![
            root,
            left,
            right,
            ("shared.py", "def inc(x):\n    return x + 1\n"),
        ],
        vec![
            root,
            left,
            right,
            shared,
            ("other.py", "from other import f\ndef f(x):\n    return x\n"),
        ],
        vec![
            shared,
            (
                "broken.py",
                "from missing import twice\ndef a(x):\n    return twice(x)\n",
            ),
        ],
    ] {
        let fixture = Fixture::new(&invalid);
        let before = fixture.files();
        assert!(discover_canonical_migration(&fixture.root).is_err());
        assert_eq!(before, fixture.files());
    }
}

/// `T-AF-SNAPSHOT-GOVERNANCE-0001-R23-039`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R23
#[test]
fn automatic_python_keeps_sibling_imports_and_rejects_unresolved_ownership() {
    use fortress_core::bootstrap::{CanonicalDiscovery, discover_canonical_migration};
    let library = "def double(x):\r\n    return x * 2  # café\r\n";
    let owner = "from scores import double\n\ndef adjust(value):\n    return double(value) + 1\n";
    for files in [
        vec![("scores.py", library)],
        vec![("scores.py", library), ("adjustments.py", owner)],
        vec![
            ("rates/scores.py", library),
            ("rates/adjustments.py", owner),
            ("native/main.rs", "fn main() {}\n"),
        ],
    ] {
        let fixture = Fixture::new(&files);
        let before = fixture.files();
        let CanonicalDiscovery::Proposed(plan) =
            discover_canonical_migration(&fixture.root).unwrap()
        else {
            panic!("expected plan")
        };
        assert!(plan.is_ready(), "{:?}", json(&plan)["unresolved_choices"]);
        assert_eq!(before, fixture.files());
        apply_repository_onboarding(&fixture.root, &plan).unwrap();
        let after = fixture.files();
        for (file, _) in files {
            let (prefix, name) = file
                .rsplit_once('/')
                .map_or((String::new(), file), |(dir, name)| {
                    (format!("{dir}/"), name)
                });
            assert_eq!(before[file], after[&format!("{prefix}_code/{name}")]);
        }
        let CanonicalDiscovery::Unchanged(result) =
            discover_canonical_migration(&fixture.root).unwrap()
        else {
            panic!("unexpected edit")
        };
        assert_eq!(result["operations"], serde_json::json!([]));
        assert_eq!(after, fixture.files());
    }
    let deep = format!(
        "from scores import double\ndef use(x):\n    return {}x",
        "x + ".repeat(4999)
    );
    for bad in [
        deep.as_str(),
        "from scores import missing\ndef use(x):\n    return missing(x)",
        "from absent import double\ndef use(x):\n    return double(x)",
        "from scores import double\ndef use(double):\n    return double(double)",
        "from scores import double\ndef use(x):\n    return __file__",
        "from scores import double\ndef use(x):\n    return double(x) +",
        "from scores import double\ndef use(x):\n    return 03",
        "from scores import double\ndef use(x):\n    return open(x)",
        "from scores import double\ndef for(x):\n    return x",
        "from scores import double\ndef use(x):\n    return x\nprint(1)",
        "# coding: latin1\nfrom scores import double\ndef use(x):\n    return x",
        library,
    ] {
        let fixture = Fixture::new(&[("scores.py", library), ("use.py", bad)]);
        let before = fixture.files();
        assert!(
            discover_canonical_migration(&fixture.root).is_err(),
            "{bad}"
        );
        assert_eq!(before, fixture.files());
    }
}

/// `T-AF-SNAPSHOT-GOVERNANCE-0001-R23-036`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R23
#[test]
fn automatic_workspace_keeps_rust_go_and_publications_in_distinct_physical_modules() {
    use fortress_core::bootstrap::{CanonicalDiscovery, discover_canonical_migration};
    let fixture = Fixture::new(&[
        (
            "collector/go.mod",
            "module example.com/collector\n\ngo 1.22\n",
        ),
        ("collector/main.go", "package main\nfunc main() {}\n"),
        (
            "calculator/src/main.rs",
            "mod score; fn main() { let _ = score::value(); }\n",
        ),
        ("calculator/src/score.rs", "pub fn value() -> u8 { 7 }\n"),
        (
            "manual/docs/start.md",
            "# Start\n\nSee the [usage guide](usage.md).\n",
        ),
        (
            "manual/docs/usage.md",
            "# Usage\n\nKeep the guide locally.\n",
        ),
    ]);
    let before = fixture.files();
    let CanonicalDiscovery::Proposed(proposal) =
        discover_canonical_migration(&fixture.root).unwrap()
    else {
        panic!("expected plan")
    };
    assert!(
        proposal.is_ready(),
        "{}",
        json(&proposal)["unresolved_choices"]
    );
    assert_eq!(
        json(&proposal)["candidate_modules"]
            .as_array()
            .unwrap()
            .len(),
        4
    );
    assert_eq!(before, fixture.files());
    apply_repository_onboarding(&fixture.root, &proposal).unwrap();
    let after = fixture.files();
    for (prior, current) in [
        ("collector/go.mod", "collector/_code/go.mod"),
        ("collector/main.go", "collector/_code/main.go"),
        ("calculator/src/main.rs", "calculator/_code/main.rs"),
        ("calculator/src/score.rs", "calculator/_code/score.rs"),
        ("manual/docs/start.md", "manual/_data/document/start.md"),
        ("manual/docs/usage.md", "manual/_data/document/usage.md"),
    ] {
        assert_eq!(after[current], before[prior]);
        assert!(!after.contains_key(prior));
    }
    assert!(after.contains_key("_docs/mods.md"));
    let CanonicalDiscovery::Unchanged(repeated) =
        discover_canonical_migration(&fixture.root).unwrap()
    else {
        panic!("expected repeat")
    };
    assert_eq!(repeated["operations"], serde_json::json!([]));
    assert_eq!(
        repeated["outstanding_readme_explanations"]
            .as_array()
            .unwrap()
            .len(),
        16
    );
    assert_eq!(fixture.files(), after);
    let invalid = Fixture::new(&[("a/main.rs", "fn main() {}"), ("b/unknown.bin", "opaque")]);
    let before = invalid.files();
    assert!(discover_canonical_migration(&invalid.root).is_err());
    assert_eq!(invalid.files(), before);
}

/// `T-AF-SNAPSHOT-GOVERNANCE-0001-R23-037`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R23
#[test]
fn automatic_dataset_reuses_snapshot_validation_and_reconciles_schema_paths() {
    use fortress_core::bootstrap::{CanonicalDiscovery, discover_canonical_migration};
    let schema = r#"{"type":"object","properties":{"id":{"type":"string"},"count":{"type":"integer","minimum":0}},"required":["id","count"]}"#;
    let a = r#"{"id":"lake","count":12}"#;
    let b = r#"{"id":"river","count":39}"#;
    let fixture = Fixture::new(&[
        ("schema.json", schema),
        ("records/lake.json", a),
        ("records/river.json", b),
    ]);
    let before = fixture.files();
    let CanonicalDiscovery::Proposed(proposal) =
        discover_canonical_migration(&fixture.root).unwrap()
    else {
        panic!("expected plan")
    };
    assert!(
        proposal.is_ready(),
        "{} {}",
        json(&proposal)["unresolved_choices"],
        json(&proposal)["predicted_findings"]
    );
    assert_eq!(fixture.files(), before);
    apply_repository_onboarding(&fixture.root, &proposal).unwrap();
    let after = fixture.files();
    assert_eq!(after["_data/schema/record.json"], schema.as_bytes());
    assert_eq!(after["_data/dataset/lake.json"], a.as_bytes());
    assert_eq!(after["_data/dataset/river.json"], b.as_bytes());
    let contract: Value = serde_json::from_slice(&after["contract.json"]).unwrap();
    assert_eq!(
        contract["content"][0]["representation"]["schema"],
        "_data/schema/record.json"
    );
    assert!(matches!(
        discover_canonical_migration(&fixture.root).unwrap(),
        CanonicalDiscovery::Unchanged(_)
    ));
    assert_eq!(after, fixture.files());
    for record in [
        a,
        r#"{"id":"estuary","count":-1}"#,
        r#"{"id":"x","id":"y","count":1}"#,
        r#"{"count":1}"#,
    ] {
        let invalid = Fixture::new(&[
            ("schema.json", schema),
            ("records/lake.json", a),
            ("records/other.json", record),
        ]);
        let before = invalid.files();
        assert!(discover_canonical_migration(&invalid.root).is_err());
        assert_eq!(invalid.files(), before);
    }
}

struct Fixture {
    root: PathBuf,
}
impl Fixture {
    fn new(files: &[(&str, &str)]) -> Self {
        let root = std::env::temp_dir().join(format!(
            "fortress-native-adoption-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        for (path, contents) in files {
            let path = root.join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, contents).unwrap();
        }
        Self { root }
    }
    fn native() -> Self {
        Self::new(&[
            (
                "Cargo.toml",
                "[workspace]\nmembers=[\"alpha\",\"beta\"]\nresolver=\"2\"\n",
            ),
            (
                "alpha/Cargo.toml",
                "[package]\nname=\"alpha\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
            ),
            ("alpha/src/lib.rs", "pub fn answer()->u8{42}\n"),
            (
                "beta/Cargo.toml",
                "[package]\nname=\"beta\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
            ),
            ("beta/src/lib.rs", "pub fn ready()->bool{true}\n"),
            (
                "README.md",
                "# Ordinary workspace\n\nApplication-owned documentation.\n",
            ),
        ])
    }
    fn options() -> OnboardingOptions {
        OnboardingOptions::new(
            Some("PF-ADOPTION-FIXTURE".into()),
            Some("Adoption Fixture".into()),
        )
    }
    fn files(&self) -> BTreeMap<String, Vec<u8>> {
        inventory(&self.root, &self.root)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}
fn inventory(root: &Path, dir: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut result = BTreeMap::new();
    for e in fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            result.extend(inventory(root, &p));
        } else {
            result.insert(
                p.strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/"),
                fs::read(p).unwrap(),
            );
        }
    }
    result
}
fn json(p: &OnboardingProposal) -> Value {
    serde_json::from_str(&p.to_canonical_json().unwrap()).unwrap()
}

/// `T-AF-SNAPSHOT-GOVERNANCE-0001-R23-024`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R23
#[test]
fn implicit_integration_targets_preserve_observer_coherence_and_explicit_disablement() {
    let f = Fixture::native();
    fs::create_dir_all(f.root.join("alpha/tests")).unwrap();
    fs::write(
        f.root.join("alpha/tests/smoke.rs"),
        "#[test] fn check(){ let _ = beta::ready(); }\n",
    )
    .unwrap();
    for (settings, explicit, expected_calls) in [
        ("", "", true),
        ("autotests=false\n", "", false),
        (
            "autotests=false\n",
            "[[test]]\nname='smoke'\npath='tests/smoke.rs'\n",
            true,
        ),
    ] {
        fs::write(f.root.join("alpha/Cargo.toml"), format!("[package]\nname='alpha'\nversion='0.1.0'\nedition='2021'\n{settings}[dev-dependencies]\nbeta={{path='../beta'}}\n{explicit}")).unwrap();
        let before = f.files();
        let proposal = discover_repository_onboarding(&f.root, &Fixture::options()).unwrap();
        assert!(proposal.is_ready(), "{}", proposal.to_human());
        let value = json(&proposal);
        let calls = value["observed_facts"]["semantic_observation"]["relationships"]["total"]
            .as_u64()
            .unwrap();
        assert_eq!(calls > 0, expected_calls);
        assert_eq!(before, f.files());
    }
}

/// `T-AF-SNAPSHOT-GOVERNANCE-0001-R23-023`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R23
#[test]
fn discovery_preserves_authored_relationships_and_nested_observed_calls() {
    let f = Fixture::native();
    fs::write(
        f.root.join("alpha/src/lib.rs"),
        "mod inline { pub mod deeper; } pub fn answer()->u8 { inline::deeper::value() }\n",
    )
    .unwrap();
    fs::create_dir_all(f.root.join("alpha/src/inline")).unwrap();
    fs::write(
        f.root.join("alpha/src/inline/deeper.rs"),
        "pub fn value()->u8 {42}\n",
    )
    .unwrap();
    let before = f.files();
    let p = discover_repository_onboarding(&f.root, &Fixture::options()).unwrap();
    assert!(p.is_ready());
    let v = json(&p);
    let relationships = &v["observed_facts"]["semantic_observation"]["relationships"];
    assert_eq!(relationships["kind"], "OBSERVED_CALLS");
    assert_eq!(relationships["permission_inferred"], false);
    let model = fortress_core::audit::compile_repository_psm(&f.root).unwrap();
    assert_eq!(relationships["total"], model.calls().len());
    for (row, call) in relationships["included"]
        .as_array()
        .unwrap()
        .iter()
        .zip(model.calls())
    {
        assert_eq!(row["caller"], call.caller());
        assert_eq!(row["callee"], serde_json::to_value(call.callee()).unwrap());
    }
    assert!(model.calls().iter().any(|call| call.callee().is_some()));
    assert_eq!(before, f.files());
    let root = v["proposed_authority"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["path"] == "contract.json")
        .unwrap();
    let mut contract: Value = serde_json::from_str(root["content"].as_str().unwrap()).unwrap();
    contract["requires"] = serde_json::json!([{"provider":"AF-DEPENDENCY-0001","capability":"CAP-API-0001","version":"^1.0.0"}]);
    contract["relationships"] =
        serde_json::json!([{"type":"verifies","target":"AF-DEPENDENCY-0001","subjects":[]}]);
    fs::write(
        f.root.join("contract.json"),
        serde_json::from_value::<fortress_core::contract_coherency::ModuleContract>(
            contract.clone(),
        )
        .unwrap()
        .to_canonical_json()
        .unwrap(),
    )
    .unwrap();
    fs::write(f.root.join("authored-operation.json"), r#"{"$schema":"urn:fortress:schema:v1:function-contract","claim":"not independently validated"}"#).unwrap();
    let existing = f.files();
    let discovered = json(&discover_repository_onboarding(&f.root, &Fixture::options()).unwrap());
    let records = discovered["existing_contracts"].as_array().unwrap();
    let module = records
        .iter()
        .find(|r| r["path"] == "contract.json")
        .unwrap();
    assert_eq!(module["requires"], contract["requires"]);
    assert_eq!(module["relationships"], contract["relationships"]);
    let unverified = records
        .iter()
        .find(|r| r["path"] == "authored-operation.json")
        .unwrap();
    assert_eq!(unverified["state"], "UNVERIFIED_DECLARATION_OCCURRENCE");
    assert!(
        !discovered["unresolved_choices"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(existing, f.files());
}

/// `T-AF-SNAPSHOT-GOVERNANCE-0001-R23-001`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R23
#[test]
fn native_discovery_is_exact_read_only_and_has_no_inferred_permissions() {
    let f = Fixture::native();
    let before = f.files();
    let p = discover_repository_onboarding(&f.root, &Fixture::options()).unwrap();
    let v = json(&p);
    assert_eq!(before, f.files());
    assert_eq!(v["schema_version"], 2);
    assert_eq!(v["mode"], "NATIVE");
    assert_eq!(v["state"], "PROPOSED");
    assert_eq!(v["actual_state"], false);
    assert_eq!(v["candidate_modules"].as_array().unwrap().len(), 3);
    for a in v["proposed_authority"].as_array().unwrap() {
        assert!(!a["content"].as_str().unwrap().contains("\"ALLOW\""));
    }
    let second = discover_repository_onboarding(&f.root, &Fixture::options()).unwrap();
    assert_eq!(
        p.to_canonical_json().unwrap(),
        second.to_canonical_json().unwrap()
    );
    assert_eq!(
        OnboardingProposal::from_json_str(&p.to_canonical_json().unwrap())
            .unwrap()
            .digest(),
        p.digest()
    );
}

/// `T-AF-SNAPSHOT-GOVERNANCE-0001-R23-025`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R23
#[test]
fn native_go_workspace_suggests_reviewable_module_boundaries_without_semantic_overclaim() {
    let fixture = Fixture::new(&[
        ("go.work", "go 1.22\nuse (\n    ./alpha\n    ./beta\n)\n"),
        ("alpha/go.mod", "module example.com/alpha\n\ngo 1.22\n"),
        (
            "alpha/alpha.go",
            "package alpha\nfunc Ready() bool { return true }\n",
        ),
        ("beta/go.mod", "module example.com/beta\n\ngo 1.22\n"),
        (
            "beta/beta.go",
            "package beta\nfunc Ready() bool { return true }\n",
        ),
    ]);
    let original = fixture.files();
    let proposal = discover_repository_onboarding(&fixture.root, &Fixture::options()).unwrap();
    let value = json(&proposal);
    assert_eq!(value["mode"], "NATIVE");
    assert_eq!(
        value["observed_facts"]["go_manifests"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    let modules = value["candidate_modules"].as_array().unwrap();
    assert_eq!(modules.len(), 3);
    for directory in ["alpha", "beta"] {
        let module = modules
            .iter()
            .find(|module| module["choice"]["contract"] == format!("{directory}/contract.json"))
            .unwrap();
        assert_eq!(module["basis"], "OBSERVED_GO_MANIFEST_BOUNDARY");
        assert_eq!(module["choice"]["bindings"][0]["path"], directory);
        assert!(
            module["rationale"]
                .as_str()
                .unwrap()
                .contains("require separate native verification")
        );
    }
    assert_eq!(value["observed_facts"]["permissions_inferred"], false);
    assert_eq!(value["observed_facts"]["project_code_execution"], "NOT_RUN");
    assert_eq!(original, fixture.files());
    assert_eq!(
        proposal.to_canonical_json().unwrap(),
        discover_repository_onboarding(&fixture.root, &Fixture::options())
            .unwrap()
            .to_canonical_json()
            .unwrap()
    );
    assert!(proposal.is_ready(), "{}", proposal.to_human());
    apply_repository_onboarding(&fixture.root, &proposal).unwrap();
    for (path, bytes) in original {
        assert_eq!(fs::read(fixture.root.join(path)).unwrap(), bytes);
    }
    assert!(fixture.root.join("alpha/contract.json").is_file());
    assert!(fixture.root.join("beta/contract.json").is_file());
    let audit = audit_repository(&fixture.root).unwrap();
    for rule_id in [
        "ARCH-REALIZATION-001",
        "PROGRAM-DOMAIN-001",
        "PROGRAM-EFFECT-001",
    ] {
        let rule = audit
            .rules()
            .iter()
            .find(|rule| rule.rule_id() == rule_id)
            .unwrap();
        assert_eq!(rule.state(), RuleExecutionState::Unsupported, "{rule_id}");
        assert!(
            rule.detail()
                .contains("lacks complete admitted Go semantic coverage")
        );
    }
    assert!(!audit.enforcement_success());
}

/// `T-AF-SNAPSHOT-GOVERNANCE-0001-R23-026`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R23
#[test]
fn mixed_cargo_and_go_directory_proposes_one_reviewable_module() {
    let fixture = Fixture::native();
    fs::write(
        fixture.root.join("alpha/go.mod"),
        "module example.com/alpha\n\ngo 1.22\n",
    )
    .unwrap();
    fs::write(
        fixture.root.join("alpha/alpha.go"),
        "package alpha\nfunc Ready() bool { return true }\n",
    )
    .unwrap();
    let original = fixture.files();
    let proposal = discover_repository_onboarding(&fixture.root, &Fixture::options()).unwrap();
    let value = json(&proposal);
    let modules = value["candidate_modules"].as_array().unwrap();
    assert_eq!(modules.len(), 3);
    let alpha = modules
        .iter()
        .find(|module| module["choice"]["contract"] == "alpha/contract.json")
        .unwrap();
    assert_eq!(alpha["basis"], "OBSERVED_CARGO_AND_GO_BOUNDARY");
    assert!(
        alpha["rationale"]
            .as_str()
            .unwrap()
            .contains("separate native verification")
    );
    assert_eq!(original, fixture.files());
}

/// `T-AF-SNAPSHOT-GOVERNANCE-0001-R23-002`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R23
#[test]
fn native_application_preserves_all_existing_bytes_and_uses_shared_receipts() {
    let f = Fixture::native();
    let before = f.files();
    let p = discover_repository_onboarding(&f.root, &Fixture::options()).unwrap();
    assert!(p.is_ready(), "{}", json(&p)["unresolved_choices"]);
    let applied = apply_repository_onboarding(&f.root, &p).unwrap();
    let v: Value = serde_json::from_str(&applied.to_canonical_json().unwrap()).unwrap();
    for (path, bytes) in before {
        assert_eq!(fs::read(f.root.join(&path)).unwrap(), bytes, "{path}");
    }
    assert!(!f.root.join("_data").exists());
    assert!(!f.root.join("_info").exists());
    assert!(f.root.join("__fortress/.fsconfig").is_file());
    assert!(f.root.join("alpha/contract.json").is_file());
    assert!(
        v["migration_receipt_ref"]
            .as_str()
            .unwrap()
            .starts_with("sha256:")
    );
    assert_eq!(v["certification"], "NOT_ESTABLISHED");
}

/// `T-AF-SNAPSHOT-GOVERNANCE-0001-R23-003`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R23
#[test]
fn stale_or_tampered_review_writes_nothing() {
    let f = Fixture::native();
    let p = discover_repository_onboarding(&f.root, &Fixture::options()).unwrap();
    let tampered = p
        .to_canonical_json()
        .unwrap()
        .replace("Adoption Fixture", "Altered Fixture");
    assert!(OnboardingProposal::from_json_str(&tampered).is_err());
    fs::write(f.root.join("alpha/src/lib.rs"), "pub fn answer()->u8{43}\n").unwrap();
    let before = f.files();
    assert!(apply_repository_onboarding(&f.root, &p).is_err());
    assert_eq!(before, f.files());
}

/// `T-AF-SNAPSHOT-GOVERNANCE-0001-R23-004`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R23
#[test]
fn canonical_recursive_proposals_keep_strict_filing_and_do_not_create_empty_elements() {
    let f = Fixture::new(&[
        ("child/_code/value.rs", "pub fn value()->u8{7}\n"),
        ("child/grand/_code/measure.rs", "pub fn measure()->u8{7}\n"),
        ("child/grand/_data/settings.json", "{\"value\":7}\n"),
        (
            "child/grand/_info/trace.json",
            "{\"observation\":\"unverified\"}\n",
        ),
    ]);
    let o = Fixture::options().with_mode(OnboardingMode::Canonical);
    let p = discover_repository_onboarding(&f.root, &o).unwrap();
    assert!(p.is_ready(), "{}", p.to_canonical_json().unwrap());
    let v = json(&p);
    assert_eq!(v["mode"], "CANONICAL");
    apply_repository_onboarding(&f.root, &p).unwrap();
    assert!(f.root.join("child/README.md").is_file());
    assert!(f.root.join("child/_docs/code_docs.md").is_file());
    assert!(f.root.join("_docs/modules_docs.md").is_file());
    assert!(f.root.join("child/grand/contract.json").is_file());
    assert!(f.root.join("child/grand/_docs/data_docs.md").is_file());
    assert!(f.root.join("child/grand/_docs/info_docs.md").is_file());
    assert!(f.root.join("child/grand/_docs/code_docs.md").is_file());
    assert!(!f.root.join("child/_data").exists());
    assert!(!f.root.join("child/_info").exists());
    let report = fortress_core::audit::audit_repository(&f.root).unwrap();
    assert!(
        !report
            .findings()
            .iter()
            .any(|x| matches!(x.rule_id(), "REPO-MODULE-001" | "REPO-DOCS-001")),
        "{}",
        report.to_json_pretty().unwrap()
    );
}

/// `T-AF-SNAPSHOT-GOVERNANCE-0001-R23-005`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R23
#[test]
fn partial_or_conflicting_authority_is_not_overwritten() {
    let f = Fixture::native();
    fs::create_dir(f.root.join("__fortress")).unwrap();
    fs::write(f.root.join("__fortress/.fsconfig"), "{}").unwrap();
    let before = f.files();
    if let Ok(p) = discover_repository_onboarding(&f.root, &Fixture::options()) {
        assert!(!p.is_ready());
        assert!(apply_repository_onboarding(&f.root, &p).is_err());
    }
    assert_eq!(before, f.files());
}

/// `T-AF-SNAPSHOT-GOVERNANCE-0001-R23-006`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R23
#[test]
fn initial_residue_requires_exact_target_and_explicit_finding_selection() {
    let f = Fixture::native();
    let p = discover_repository_onboarding(&f.root, &Fixture::options()).unwrap();
    let before = f.files();
    assert!(
        review_onboarding_baseline(&f.root, &p, &format!("sha256:{}", "a".repeat(64)), &[])
            .is_err()
    );
    assert_eq!(before, f.files());
    let state = json(&p)["assessment"]["predicted_state_ref"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(
        review_onboarding_baseline(&f.root, &p, &state, &["unobserved-finding".into()]).is_err()
    );
    assert_eq!(before, f.files());
    let reviewed = review_onboarding_baseline(&f.root, &p, &state, &[]).unwrap();
    assert_eq!(
        json(&reviewed)["baseline_review"]["finding_ids"],
        serde_json::json!([])
    );
}

/// `T-AF-SNAPSHOT-GOVERNANCE-0001-R23-007`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R23
#[test]
fn native_requests_cannot_change_source_or_infer_grants() {
    use fortress_core::migration_governance::MigrationOperation;
    let f = Fixture::native();
    let before = f.files();
    let request = Fixture::options().with_source_operations(vec![MigrationOperation::CreateFile {
        path: "src/permission.rs".into(),
        postimage: b"// approved".to_vec(),
    }]);
    assert!(discover_repository_onboarding(&f.root, &request).is_err());
    assert!(OnboardingOptions::from_json_str(r#"{"schema_version":1,"approved":true}"#).is_err());
    assert!(
        OnboardingOptions::from_json_str(r#"{"schema_version":1,"schema_version":1}"#).is_err()
    );
    assert!(OnboardingOptions::from_json_str(r#"{"schema_version":99}"#).is_err());
    assert_eq!(before, f.files());
}

/// `T-AF-SNAPSHOT-GOVERNANCE-0001-R23-008`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R23
#[test]
fn module_identity_and_parent_ambiguity_are_rejected_before_writing() {
    use fortress_core::bootstrap::OnboardingModuleChoice;
    let f = Fixture::native();
    let before = f.files();
    let root = OnboardingModuleChoice {
        module: "PF-ADOPTION-FIXTURE".into(),
        display_name: "Root".into(),
        contract: "contract.json".into(),
        parent: String::new(),
        bindings: vec![],
    };
    let request = Fixture::options().with_modules(vec![root.clone(), root.clone()]);
    assert!(discover_repository_onboarding(&f.root, &request).is_err());
    let child = OnboardingModuleChoice {
        module: "MOD-CHILD".into(),
        display_name: "Child".into(),
        contract: "child/contract.json".into(),
        parent: "MOD-MISSING".into(),
        bindings: vec![],
    };
    assert!(
        discover_repository_onboarding(
            &f.root,
            &Fixture::options().with_modules(vec![root, child])
        )
        .is_err()
    );
    assert_eq!(before, f.files());
}

/// `T-AF-SNAPSHOT-GOVERNANCE-0001-R23-009`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R23
#[test]
fn unsupported_profiles_and_forged_initial_exceptions_are_not_permission() {
    use fortress_core::bootstrap::OnboardingAuthorityFile;
    let f = Fixture::native();
    let before = f.files();
    assert!(
        discover_repository_onboarding(
            &f.root,
            &Fixture::options().with_profiles(vec!["GOV-UNREGISTERED".into()], vec![])
        )
        .is_err()
    );
    let document = serde_json::json!({"$schema":"urn:fortress:schema:v2:finding-governance","schema_version":2,"approved":true});
    let request = Fixture::options().with_authority_files(vec![OnboardingAuthorityFile {
        path: "__fortress/governance/finding_governance.json".into(),
        content: document.to_string(),
    }]);
    assert!(discover_repository_onboarding(&f.root, &request).is_err());
    assert_eq!(before, f.files());
}

/// `T-AF-SNAPSHOT-GOVERNANCE-0001-R23-010`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R23
#[test]
fn canonical_adoption_does_not_accept_retired_or_unfiled_grammar() {
    let f = Fixture::new(&[("WrongName/src/lib.rs", "pub fn x() {}\n")]);
    let before = f.files();
    let p = discover_repository_onboarding(
        &f.root,
        &Fixture::options().with_mode(OnboardingMode::Canonical),
    )
    .unwrap();
    assert!(!p.is_ready());
    assert!(apply_repository_onboarding(&f.root, &p).is_err());
    assert_eq!(before, f.files());
    let metadata_only = Fixture::new(&[("child/_data/settings.json", "{}\n")]);
    let p = discover_repository_onboarding(
        &metadata_only.root,
        &Fixture::options().with_mode(OnboardingMode::Canonical),
    )
    .unwrap();
    assert!(!p.is_ready());
}

struct CancelAfterInstall;
impl fortress_core::migration_governance::MutationObserver for CancelAfterInstall {
    fn boundary(
        &self,
        _: u64,
        b: fortress_core::migration_governance::MutationBoundary,
        p: fortress_core::migration_governance::BoundaryPhase,
    ) -> Result<(), fortress_core::migration_governance::MigrationError> {
        use fortress_core::migration_governance::{
            BoundaryPhase, MigrationError, MutationBoundary,
        };
        if b == MutationBoundary::Install && p == BoundaryPhase::After {
            return Err(MigrationError {
                code: "CANCELLED".into(),
                message: "Injected cancellation after a durable source installation".into(),
                transaction_ref: None,
            });
        }
        Ok(())
    }
}

/// `T-AF-SNAPSHOT-GOVERNANCE-0001-R23-011`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R23
#[test]
fn interrupted_application_uses_shared_verified_rollback() {
    use fortress_core::bootstrap::{
        BootstrapError, apply_repository_onboarding_with_ports, recover_repository_onboarding,
    };
    use fortress_core::migration_governance::{MigrationRecoveryMode, NoMutationFaults};
    let f = Fixture::native();
    let before = f.files();
    let proposal = discover_repository_onboarding(&f.root, &Fixture::options()).unwrap();
    let storage = fortress_core::migration_adapter::default_migration_storage().unwrap();
    let err = apply_repository_onboarding_with_ports(
        &f.root,
        &proposal,
        None,
        &storage,
        &CancelAfterInstall,
    )
    .unwrap_err();
    let transaction = match err {
        BootstrapError::Migration(e) => e.transaction_ref.unwrap(),
        e => panic!("{e}"),
    };
    let restored = recover_repository_onboarding(
        &f.root,
        &proposal,
        &transaction,
        MigrationRecoveryMode::Rollback,
        None,
        &storage,
        &NoMutationFaults,
    )
    .unwrap();
    assert_eq!(restored.outcome, "ROLLED_BACK_BYTES_VERIFIED");
    assert_eq!(before, f.files());
}

/// `T-AF-SNAPSHOT-GOVERNANCE-0001-R23-012`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R23
#[test]
fn readable_inspection_is_a_projection_of_loaded_evidence() {
    let f = Fixture::native();
    let proposal = discover_repository_onboarding(&f.root, &Fixture::options()).unwrap();
    let before = f.files();
    let human = proposal.to_human();
    let machine = json(&proposal);
    assert!(human.contains(proposal.digest()));
    assert!(human.contains(machine["base_source_ref"].as_str().unwrap()));
    for module in machine["candidate_modules"].as_array().unwrap() {
        let id = module["choice"]["module"].as_str().unwrap();
        assert_eq!(
            serde_json::to_value(proposal.resolve_module(id).unwrap()).unwrap(),
            module["choice"]
        );
    }
    assert!(proposal.resolve_module("unavailable").is_err());
    assert_eq!(before, f.files());
}

/// `T-AF-SNAPSHOT-GOVERNANCE-0001-R23-013`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R23
#[test]
fn selected_historical_residue_preserves_raw_violations_and_exact_origin() {
    use fortress_core::bootstrap::OnboardingAuthorityFile;
    fs::metadata(std::env::temp_dir()).unwrap();
    let f = Fixture::native();
    fs::write(
        f.root.join("alpha/src/lib.rs"),
        "pub fn write(){ std::fs::write(\"x\",b\"a\").unwrap(); }\n",
    )
    .unwrap();
    let initial = discover_repository_onboarding(&f.root, &Fixture::options()).unwrap();
    let artifact = json(&initial)["proposed_authority"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["path"] == "alpha/contract.json")
        .unwrap()
        .clone();
    let mut contract: Value = serde_json::from_str(artifact["content"].as_str().unwrap()).unwrap();
    contract["semantic_policy"]["capabilities"]["deny"] = serde_json::json!(["filesystem"]);
    let typed: fortress_core::contract_coherency::ModuleContract =
        serde_json::from_value(contract).unwrap();
    let request = Fixture::options().with_authority_files(vec![OnboardingAuthorityFile {
        path: "alpha/contract.json".into(),
        content: typed.to_canonical_json().unwrap(),
    }]);
    let p = discover_repository_onboarding(&f.root, &request).unwrap();
    let v = json(&p);
    let findings = v["predicted_findings"].as_array().unwrap();
    let eligible: Vec<String> = findings
        .iter()
        .filter(|f| f["identity_eligibility"] == "ELIGIBLE")
        .map(|f| f["finding_id"].as_str().unwrap().to_owned())
        .collect();
    assert!(!eligible.is_empty(), "{findings:?}");
    let state = p.assessment().unwrap().predicted_state().digest().unwrap();
    let reviewed = review_onboarding_baseline(&f.root, &p, &state, &eligible).unwrap();
    let r = json(&reviewed);
    assert_eq!(r["predicted_findings"], v["predicted_findings"]);
    assert_eq!(
        r["baseline_origin_assessment"]["evaluation_ref"],
        v["assessment"]["evaluation_ref"]
    );
    assert_eq!(
        r["baseline_review"]["finding_ids"],
        serde_json::to_value(&eligible).unwrap()
    );
    assert_eq!(r["baseline_origin_assessment"]["actual_state"], false);
}

/// `T-AF-SNAPSHOT-GOVERNANCE-0001-R23-014`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R23
#[test]
fn canonical_exact_moves_are_reviewed_without_another_filesystem_writer() {
    use fortress_core::migration_governance::MigrationOperation;
    let f = Fixture::new(&[("value.rs", "pub fn value()->u8{7}\n")]);
    let bytes = fs::read(f.root.join("value.rs")).unwrap();
    let options = Fixture::options()
        .with_mode(OnboardingMode::Canonical)
        .with_source_operations(vec![MigrationOperation::MovePath {
            source: "value.rs".into(),
            destination: "service/_code/value.rs".into(),
            preimage: bytes.clone(),
        }]);
    let p = discover_repository_onboarding(&f.root, &options).unwrap();
    assert!(p.is_ready(), "{}", json(&p)["unresolved_choices"]);
    assert!(f.root.join("value.rs").exists());
    assert!(!f.root.join("service").exists());
    apply_repository_onboarding(&f.root, &p).unwrap();
    assert!(!f.root.join("value.rs").exists());
    assert_eq!(
        fs::read(f.root.join("service/_code/value.rs")).unwrap(),
        bytes
    );
    assert!(f.root.join("service/contract.json").is_file());
}

/// `T-AF-SNAPSHOT-GOVERNANCE-0001-R23-015`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R23
#[test]
fn public_onboarding_serializers_validate_against_registered_schemas() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let manifest: Value = serde_json::from_slice(
        &fs::read(root.join("engine/standard_registry/_data/schema_manifest.json")).unwrap(),
    )
    .unwrap();
    let schemas: Vec<Value> = manifest["schemas"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| {
            serde_json::from_slice(&fs::read(root.join(p.as_str().unwrap())).unwrap()).unwrap()
        })
        .collect();
    let f = Fixture::native();
    let p = discover_repository_onboarding(&f.root, &Fixture::options()).unwrap();
    let result = apply_repository_onboarding(&f.root, &p).unwrap();
    let cargo = Fixture::new(&[
        (
            "Cargo.toml",
            "[package]\nname='sample'\nversion='0.1.0'\nedition='2024'\n",
        ),
        ("src/lib.rs", "pub fn value()->u8{7}\n"),
    ]);
    let fortress_core::bootstrap::CanonicalDiscovery::Proposed(edited) =
        fortress_core::bootstrap::discover_canonical_migration(&cargo.root).unwrap()
    else {
        panic!("missing Cargo proposal")
    };
    let records = [
        (
            "urn:fortress:schema:v3:repository-bootstrap-proposal",
            json(&edited),
        ),
        (
            "urn:fortress:schema:v1:repository-onboarding-request",
            serde_json::to_value(p.request()).unwrap(),
        ),
        (
            "urn:fortress:schema:v2:repository-bootstrap-proposal",
            json(&p),
        ),
        (
            "urn:fortress:derived:v1:repository-onboarding-result",
            serde_json::from_str(&result.to_canonical_json().unwrap()).unwrap(),
        ),
        (
            "urn:fortress:schema:v8:control-layout",
            serde_json::from_str(fortress_core::control_layout::CONTROL_LAYOUT_SOURCE).unwrap(),
        ),
    ];
    for (id, value) in records {
        let schema = schemas.iter().find(|s| s["$id"] == id).unwrap();
        let resources = schemas.iter().map(|s| {
            (
                s["$id"].as_str().unwrap().to_owned(),
                jsonschema::Resource::from_contents(s.clone()).unwrap(),
            )
        });
        let validator = jsonschema::options()
            .with_resources(resources)
            .build(schema)
            .unwrap();
        validator
            .validate(&value)
            .unwrap_or_else(|e| panic!("{id}: {e}"));
    }
}

/// `T-AF-SNAPSHOT-GOVERNANCE-0001-R23-016`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R23
#[test]
fn linked_authority_escapes_never_modify_the_external_target() {
    let f = Fixture::native();
    let outside = Fixture::new(&[("sentinel", "independent bytes")]);
    let before = outside.files();
    let link = f.root.join("__fortress");
    #[cfg(windows)]
    {
        let output = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&link)
            .arg(&outside.root)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside.root, &link).unwrap();
    let refused = match discover_repository_onboarding(&f.root, &Fixture::options()) {
        Err(_) => true,
        Ok(p) => !p.is_ready() && apply_repository_onboarding(&f.root, &p).is_err(),
    };
    #[cfg(windows)]
    fs::remove_dir(link).unwrap();
    #[cfg(unix)]
    fs::remove_file(link).unwrap();
    assert!(refused);
    assert_eq!(before, outside.files());
}

/// `T-AF-SNAPSHOT-GOVERNANCE-0001-R23-017`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R23
#[test]
fn duplicate_readable_module_names_require_qualified_identity() {
    use fortress_core::bootstrap::OnboardingModuleChoice;
    let f = Fixture::native();
    let original = discover_repository_onboarding(&f.root, &Fixture::options()).unwrap();
    let choices: Vec<OnboardingModuleChoice> = json(&original)["candidate_modules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| {
            let mut c = m["choice"].clone();
            if !c["parent"].as_str().unwrap().is_empty() {
                c["display_name"] = "Shared name".into();
            }
            serde_json::from_value(c).unwrap()
        })
        .collect();
    let p =
        discover_repository_onboarding(&f.root, &Fixture::options().with_modules(choices)).unwrap();
    assert!(p.resolve_module("Shared name").is_err());
    assert!(p.resolve_module("Adoption Fixture::Shared name").is_err());
    assert!(p.resolve_module("PF-ADOPTION-FIXTURE-ALPHA").is_ok());
}

/// `T-AF-SNAPSHOT-GOVERNANCE-0001-R23-018`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R23
#[test]
fn case_colliding_control_roots_are_not_silently_initialized() {
    let f = Fixture::native();
    fs::create_dir(f.root.join("__Fortress")).unwrap();
    fs::write(f.root.join("__Fortress/.fsconfig"), "{}").unwrap();
    let before = f.files();
    match discover_repository_onboarding(&f.root, &Fixture::options()) {
        Err(_) => {}
        Ok(p) => {
            assert!(!p.is_ready());
            assert!(apply_repository_onboarding(&f.root, &p).is_err());
        }
    }
    assert_eq!(before, f.files());
}

/// `T-AF-SNAPSHOT-GOVERNANCE-0001-R23-019`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R23
#[test]
fn recovery_preserves_independently_modified_authority() {
    use fortress_core::bootstrap::{
        BootstrapError, apply_repository_onboarding_with_ports, recover_repository_onboarding,
    };
    use fortress_core::migration_governance::{MigrationRecoveryMode, NoMutationFaults};
    let f = Fixture::native();
    let before = f.files();
    let proposal = discover_repository_onboarding(&f.root, &Fixture::options()).unwrap();
    let storage = fortress_core::migration_adapter::default_migration_storage().unwrap();
    let transaction = match apply_repository_onboarding_with_ports(
        &f.root,
        &proposal,
        None,
        &storage,
        &CancelAfterInstall,
    )
    .unwrap_err()
    {
        BootstrapError::Migration(e) => e.transaction_ref.unwrap(),
        e => panic!("{e}"),
    };
    assert!(fortress_core::audit::compile_repository_state_view(&f.root).is_err());
    let installed = f
        .files()
        .into_iter()
        .find(|(p, _)| !before.contains_key(p))
        .unwrap();
    fs::write(f.root.join(&installed.0), "independent user content").unwrap();
    assert!(
        recover_repository_onboarding(
            &f.root,
            &proposal,
            &transaction,
            MigrationRecoveryMode::Rollback,
            None,
            &storage,
            &NoMutationFaults
        )
        .is_err()
    );
    assert_eq!(
        fs::read(f.root.join(&installed.0)).unwrap(),
        b"independent user content"
    );
    fs::write(f.root.join(&installed.0), installed.1).unwrap();
    recover_repository_onboarding(
        &f.root,
        &proposal,
        &transaction,
        MigrationRecoveryMode::Rollback,
        None,
        &storage,
        &NoMutationFaults,
    )
    .unwrap();
    assert_eq!(before, f.files());
}

/// `T-AF-SNAPSHOT-GOVERNANCE-0001-R23-020`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R23
#[test]
fn interrupted_native_adoption_resumes_only_to_the_verified_target() {
    use fortress_core::bootstrap::{
        BootstrapError, apply_repository_onboarding_with_ports, recover_repository_onboarding,
    };
    use fortress_core::migration_governance::{MigrationRecoveryMode, NoMutationFaults};
    let f = Fixture::native();
    let before = f.files();
    let proposal = discover_repository_onboarding(&f.root, &Fixture::options()).unwrap();
    let storage = fortress_core::migration_adapter::default_migration_storage().unwrap();
    let transaction = match apply_repository_onboarding_with_ports(
        &f.root,
        &proposal,
        None,
        &storage,
        &CancelAfterInstall,
    )
    .unwrap_err()
    {
        BootstrapError::Migration(e) => e.transaction_ref.unwrap(),
        e => panic!("{e}"),
    };
    let recovered = recover_repository_onboarding(
        &f.root,
        &proposal,
        &transaction,
        MigrationRecoveryMode::Resume,
        None,
        &storage,
        &NoMutationFaults,
    )
    .unwrap();
    assert_eq!(recovered.outcome, "COMMITTED_ACTUAL_TARGET_VERIFIED");
    assert!(recovered.receipt.is_some());
    for (path, bytes) in before {
        assert_eq!(fs::read(f.root.join(path)).unwrap(), bytes);
    }
}

/// `T-AF-SNAPSHOT-GOVERNANCE-0001-R23-021`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R23
#[test]
fn bounded_requests_fail_before_analysis_and_missing_choices_remain_reviewable() {
    let f = Fixture::native();
    let before = f.files();
    let request = serde_json::json!({"schema_version":1,"governance_profiles":vec!["GOV-FORTRESS-NATIVE";65]});
    assert!(OnboardingOptions::from_json_str(&request.to_string()).is_err());
    let partial = OnboardingOptions::new(Some("PF-REVIEW-PENDING".into()), None);
    let p = discover_repository_onboarding(&f.root, &partial).unwrap();
    assert!(!p.is_ready());
    assert!(
        json(&p)["unresolved_choices"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["code"] == "DISPLAY_NAME_REQUIRED")
    );
    assert_eq!(before, f.files());
}

/// `T-AF-SNAPSHOT-GOVERNANCE-0001-R23-022`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R23
#[test]
fn rehashed_records_cannot_mislabel_authority_or_native_source_operations() {
    use sha2::{Digest, Sha256};
    let f = Fixture::native();
    let p = discover_repository_onboarding(&f.root, &Fixture::options()).unwrap();
    let before = f.files();
    let rehash = |mut value: Value| {
        value["proposal_digest"] = "".into();
        value["proposal_digest"] = format!(
            "sha256:{:x}",
            Sha256::digest(serde_json_canonicalizer::to_vec(&value).unwrap())
        )
        .into();
        value.to_string()
    };
    let mut unknown = json(&p);
    unknown["proposed_authority"][0]["authority_kind"] = "APPROVAL".into();
    assert!(OnboardingProposal::from_json_str(&rehash(unknown)).is_err());
    let mut source = json(&p);
    source["operations"][0]["path"] = "alpha/src/lib.rs".into();
    assert!(OnboardingProposal::from_json_str(&rehash(source)).is_err());
    let mut context = json(&p);
    context["context_ref"] = format!("sha256:{}", "a".repeat(64)).into();
    assert!(OnboardingProposal::from_json_str(&rehash(context)).is_err());
    assert_eq!(before, f.files());
}

/// `T-AF-SNAPSHOT-GOVERNANCE-0001-R23-028`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R23
#[test]
fn reviewed_publication_moves_preserve_originals_and_do_not_require_a_suite() {
    use fortress_core::audit::{CertificationPreparation, prepare_repository_certification};
    use fortress_core::bootstrap::OnboardingAuthorityFile;
    use fortress_core::certification::CertificationStatus;
    use fortress_core::contract_coherency::ModuleContract;
    use fortress_core::migration_governance::MigrationOperation;
    let text = "# Introduction\r\n\r\nAn orbit describes a path about another body.\r\n";
    let original = "intro.md";
    let destination = "_data/document/introduction.md";
    let f = Fixture::new(&[(original, text)]);
    let contract:ModuleContract=serde_json::from_value(serde_json::json!({
        "$schema":"urn:fortress:schema:v5:module-contract","schema_version":5,
        "id":"PF-ADOPTION-FIXTURE","display_name":"Adoption Fixture",
        "ecosystem":{"repository_grammar":1,"standard":{"id":"STD-FORTRESS-ENGINEERING","edition":"1.0.0-draft.4"}},
        "provides":[],"requires":[],"relationships":[],"constraints":[],"guarantees":[],
        "features":[],"behavior":[],"content":[{"scope":"_data/document","responsibility":"Orbital mechanics",
            "representation":{"kind":"markdown","sections":["Introduction"]}}]
    })).unwrap();
    let options = Fixture::options()
        .with_mode(OnboardingMode::Canonical)
        .with_authority_files(vec![OnboardingAuthorityFile {
            path: "contract.json".into(),
            content: contract.to_canonical_json().unwrap(),
        }])
        .with_source_operations(vec![MigrationOperation::MovePath {
            source: original.into(),
            destination: destination.into(),
            preimage: text.as_bytes().to_vec(),
        }]);
    let before = f.files();
    let proposal = discover_repository_onboarding(&f.root, &options).unwrap();
    assert_eq!(before, f.files());
    assert!(
        proposal.is_ready(),
        "{}",
        json(&proposal)["unresolved_choices"]
    );
    apply_repository_onboarding(&f.root, &proposal).unwrap();
    assert!(!f.root.join(original).exists());
    assert_eq!(fs::read(f.root.join(destination)).unwrap(), text.as_bytes());
    assert!(!f.root.join("_code").exists());
    assert!(!f.root.join("_docs/code_docs.md").exists());
    assert!(f.root.join("_docs/data_docs.md").is_file());
    let governance = f
        .root
        .join(fortress_core::finding_governance::FINDING_GOVERNANCE_PATH);
    assert!(governance.is_file());
    let certify = || prepare_repository_certification(&f.root, None);
    let CertificationPreparation::Content(bundle) = certify().unwrap() else {
        panic!("unexpected native execution")
    };
    assert_eq!(
        bundle.products().certification.status(),
        CertificationStatus::Pass
    );
    fs::write(governance, b"{}").unwrap();
    assert!(certify().is_err());
}

/// `T-AF-SNAPSHOT-GOVERNANCE-0001-R23-029`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R23
#[test]
fn canonical_publication_proposals_follow_physical_responsibilities_and_require_review() {
    use fortress_core::audit::{CertificationPreparation, prepare_repository_certification};
    use fortress_core::certification::CertificationStatus;
    let options = Fixture::options().with_mode(OnboardingMode::Canonical);
    let a = "history/_data/document/periods/early.md";
    let b = "science/_data/document/orbits.md";
    let f = Fixture::new(&[
        (
            a,
            "# History\n\nThe first observations predate the telescope.",
        ),
        (b, "# Orbits\n\nThe Moon orbits the Earth."),
    ]);
    let original = f.files();
    let proposal = discover_repository_onboarding(&f.root, &options).unwrap();
    assert_eq!(original, f.files());
    assert!(
        proposal.is_ready(),
        "{}",
        json(&proposal)["unresolved_choices"]
    );
    let value = json(&proposal);
    assert_eq!(value["actual_state"], false);
    assert_eq!(value["observed_facts"]["permissions_inferred"], false);
    apply_repository_onboarding(&f.root, &proposal).unwrap();
    assert!(f.root.join("_docs/modules_docs.md").is_file());
    assert!(!f.root.join("_docs/data_docs.md").exists());
    assert!(f.root.join("science/_docs/data_docs.md").is_file());
    assert!(f.root.join("history/_docs/data_docs.md").is_file());
    for (path, bytes) in original {
        assert_eq!(fs::read(f.root.join(path)).unwrap(), bytes);
    }
    let CertificationPreparation::Content(bundle) =
        prepare_repository_certification(&f.root, None).unwrap()
    else {
        panic!("unexpected execution")
    };
    assert_eq!(
        bundle.products().certification.status(),
        CertificationStatus::Pass
    );
    for (path, text) in [
        (
            "_data/intro.md",
            "# History\n\nThe first observations predate the telescope.",
        ),
        ("_data/document/intro.md", "# History\n\nTODO"),
        ("_data/document/intro.md", "#!/bin/sh\necho hello"),
    ] {
        let invalid = Fixture::new(&[(path, text)]);
        let before = invalid.files();
        let preview = discover_repository_onboarding(&invalid.root, &options).unwrap();
        assert!(!preview.is_ready(), "{path}");
        assert_eq!(before, invalid.files());
    }
}

/// `T-AF-SNAPSHOT-GOVERNANCE-0001-R23-038`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R23
#[test]
fn automatic_cargo_moves_and_rebinds_the_target_without_rewriting_authored_metadata() {
    use fortress_core::bootstrap::{CanonicalDiscovery, discover_canonical_migration};
    let manifest =
        "# retain\r\n[package]\r\nname='sample'\r\nversion='0.1.0'\r\nedition='2024'\r\n";
    for (target, source) in [
        ("lib.rs", "pub fn value()->u8{7}\n"),
        ("main.rs", "fn main(){}\n"),
    ] {
        let fixture = Fixture::new(&[("Cargo.toml", manifest), (&format!("src/{target}"), source)]);
        let before = fixture.files();
        let CanonicalDiscovery::Proposed(plan) =
            discover_canonical_migration(&fixture.root).unwrap()
        else {
            panic!("missing plan")
        };
        let body = json(&plan);
        assert_eq!(body["schema_version"], 3);
        assert_eq!(body["request"]["schema_version"], 2);
        assert!(plan.is_ready(), "{}", body["unresolved_choices"]);
        assert_eq!(body["migration_plan"]["schema_version"], 3);
        assert_eq!(body["assessment"]["schema_version"], 2);
        assert_eq!(fixture.files(), before);
        apply_repository_onboarding(&fixture.root, &plan).unwrap();
        let actual = fs::read_to_string(fixture.root.join("_data/Cargo.toml")).unwrap();
        assert!(actual.starts_with(manifest));
        assert!(actual.ends_with(&format!("path = \"../_code/{target}\"\n")));
        assert_eq!(
            fs::read(fixture.root.join(format!("_code/{target}"))).unwrap(),
            source.as_bytes()
        );
        let after = fixture.files();
        assert!(matches!(
            discover_canonical_migration(&fixture.root).unwrap(),
            CanonicalDiscovery::Unchanged(_)
        ));
        assert_eq!(fixture.files(), after);
    }
    for version in ["1.2", "01.0.0", "abcdef", "   "] {
        let metadata = manifest.replace("0.1.0", version);
        let invalid = Fixture::new(&[("Cargo.toml", &metadata), ("src/lib.rs", "pub fn f(){}")]);
        assert!(discover_canonical_migration(&invalid.root).is_err());
    }
    for suffix in [
        "[workspace]\n",
        "[dependencies]\na={path='../a'}\n",
        "[lib]\npath='elsewhere.rs'\n",
    ] {
        let fixture = Fixture::new(&[
            ("Cargo.toml", &format!("{manifest}{suffix}")),
            ("src/lib.rs", "pub fn f(){}"),
        ]);
        let before = fixture.files();
        assert!(discover_canonical_migration(&fixture.root).is_err());
        assert_eq!(fixture.files(), before);
    }
}

/// `T-AF-SNAPSHOT-GOVERNANCE-0001-R23-041`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R23
#[test]
fn automatic_go_command_binds_shared_transitive_imports_and_rejects_open_graphs() {
    use fortress_core::bootstrap::{CanonicalDiscovery, discover_canonical_migration};
    let manifest = "module example.com/score\n\ngo 1.22\n";
    let main = "package main\nimport (\n l \"example.com/score/left\"\n \"example.com/score/right\"\n)\nfunc main(){println(l.Value()+right.Value())}\n";
    let left = "package left\nimport \"example.com/score/shared\"\nfunc Value() int{return shared.Value()}\n";
    let right = "package right\nimport `example.com/score/shared`\nfunc Value() int{return shared.Value()+1}\n";
    let shared =
        "package shared\n// import \"example.com/score/ignored\"\nfunc Value() int{return 17}\n";
    let files = [
        ("go.mod", manifest),
        ("main.go", main),
        ("left/value.go", left),
        ("right/value.go", right),
        ("shared/value.go", shared),
        ("shared/README.md", "# Shared notes\n\nKeep these notes.\n"),
    ];
    let fixture = Fixture::new(&files);
    let before = fixture.files();
    let CanonicalDiscovery::Proposed(plan) = discover_canonical_migration(&fixture.root).unwrap()
    else {
        panic!("proposal")
    };
    assert_eq!(fixture.files(), before);
    assert!(plan.is_ready(), "{}", json(&plan)["unresolved_choices"]);
    assert!(
        json(&plan)["limitations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str().unwrap().contains("test discovery"))
    );
    let applied =
        serde_json::to_value(apply_repository_onboarding(&fixture.root, &plan).unwrap()).unwrap();
    let debt = &applied["inspection"]["outstanding_readme_structure"];
    assert!(debt.to_string().contains("shared/README.md"));
    assert_eq!(applied["certification"], "NOT_ESTABLISHED");
    let after = fixture.files();
    check_distribution(&fixture, &plan, &before, &after);

    let catalog = std::str::from_utf8(&after["_docs/mods.md"]).unwrap();
    assert!(
        catalog
            .lines()
            .any(|line| line.ends_with("](../shared/README.md)"))
    );
    assert!(fortress_core::documentation::review_readmes(&after, &after, None).is_err());
    for (src, dst) in [
        ("main.go", "_code/main.go"),
        ("left/value.go", "left/_code/value.go"),
        ("right/value.go", "right/_code/value.go"),
        ("shared/value.go", "shared/_code/value.go"),
        ("shared/README.md", "shared/README.md"),
    ] {
        assert_eq!(before[src], after[dst]);
    }
    let root = std::str::from_utf8(&after["_code/go.mod"]).unwrap();
    assert!(root.starts_with(manifest));
    assert!(root.contains("require example.com/score/shared v0.0.0 // indirect"));
    assert!(root.contains("replace example.com/score/shared => ../shared/_code"));
    for name in ["left", "right"] {
        let path = format!("{name}/_code/go.mod");
        assert!(
            std::str::from_utf8(&after[&path])
                .unwrap()
                .contains("replace example.com/score/shared => ../../shared/_code")
        );
    }
    let CanonicalDiscovery::Unchanged(repeat) =
        discover_canonical_migration(&fixture.root).unwrap()
    else {
        panic!("repeat")
    };
    assert_eq!(&repeat["outstanding_readme_structure"], debt);
    assert_eq!(repeat["operations"], serde_json::json!([]));
    assert_eq!(fixture.files(), after);
    for entry in [
        "run()",
        "main(x int)",
        "main() int",
        "main(){}\nfunc main()",
    ] {
        let mut bad = files;
        let source = main.replace("main()", entry);
        bad[1].1 = &source;
        let invalid = Fixture::new(&bad);
        assert!(discover_canonical_migration(&invalid.root).is_err());
    }
    for invalid in [
        "package shared\nimport \"example.com/score/left\"\n",
        "package shared\nimport \"example.com/score/absent\"\n",
        "package shared\nimport \"other.example/tools\"\n",
        "package shared\nimport \"example.com/score/sha\\x72ed\"\n",
        "package main\nfunc main(){}\n",
    ] {
        let mut bad = files;
        bad[4].1 = invalid;
        let invalid = Fixture::new(&bad);
        let original = invalid.files();
        assert!(discover_canonical_migration(&invalid.root).is_err());
        assert_eq!(invalid.files(), original);
    }
}

/// `T-AF-SNAPSHOT-GOVERNANCE-0001-R23-042`
/// Fortress requirement: AF-SNAPSHOT-GOVERNANCE-0001-R23
#[test]
fn automatic_go_root_workflow_preserves_legacy_manifest_and_scopes_registration() {
    use fortress_core::bootstrap::{CanonicalDiscovery, discover_canonical_migration};
    use fortress_core::placement::evaluate_module_grammar;
    let workflow = "box: golang\r\nbuild:\r\n  steps:\r\n    - setup-go-workspace\r\n    # go test ./...\r\n    - script:\r\n        name: native tests\r\n        code: |\r\n          go test ./...\r\n";
    let files = [
        ("go.mod", "module example.com/units\n"),
        (
            "units.go",
            "package units\nfunc Format() string {return \"units\"}\n",
        ),
        ("LICENSE", "License text.\n"),
        (
            "README.md",
            "# Units\n\nUse Format. Contact <units@example.org>.\n",
        ),
        ("wercker.yml", workflow),
    ];
    let fixture = Fixture::new(&files);
    let before = fixture.files();
    let CanonicalDiscovery::Proposed(plan) = discover_canonical_migration(&fixture.root).unwrap()
    else {
        panic!("proposal")
    };
    assert_eq!(fixture.files(), before);
    assert!(plan.is_ready(), "{}", json(&plan)["unresolved_choices"]);
    apply_repository_onboarding(&fixture.root, &plan).unwrap();
    let after = fixture.files();
    check_distribution(&fixture, &plan, &before, &after);

    for path in ["LICENSE", "README.md"] {
        assert_eq!(after[path], before[path]);
    }
    assert_eq!(after["_code/go.mod"], before["go.mod"]);
    assert_eq!(
        after["wercker.yml"],
        workflow
            .replace("          go test", "          cd _code && go test")
            .as_bytes()
    );
    let mut paths = after.keys().cloned().collect::<Vec<_>>();
    assert!(
        evaluate_module_grammar(&paths, "1.0.0-draft.5")
            .unwrap()
            .iter()
            .any(|f| f.location().path() == Some("wercker.yml"))
    );
    for name in ["wercker.yml", ".travis.yml"] {
        paths.retain(|p| p != "wercker.yml" && p != ".travis.yml");
        paths.push(name.to_owned());
        assert!(
            !evaluate_module_grammar(&paths, "1.0.0-draft.6")
                .unwrap()
                .iter()
                .any(|f| f.location().path() == Some(name))
        );
    }
    let CanonicalDiscovery::Unchanged(again) = discover_canonical_migration(&fixture.root).unwrap()
    else {
        panic!("repeat")
    };
    assert_eq!(again["operations"], serde_json::json!([]));
    assert_eq!(fixture.files(), after);
    let mut broken = files;
    broken[3].1 = "# Units\n\n[missing](units@example.org)\n";
    let invalid = Fixture::new(&broken);
    let snapshot = invalid.files();
    let CanonicalDiscovery::Proposed(blocked) =
        discover_canonical_migration(&invalid.root).unwrap()
    else {
        panic!("blocked proposal")
    };
    assert!(!blocked.is_ready());
    assert!(
        json(&blocked)["predicted_findings"]
            .to_string()
            .contains("BROKEN_RELATIVE_LINK")
    );
    assert_eq!(invalid.files(), snapshot);
    for unknown in [
        "echo go test ./...",
        "go test ./... && echo extra",
        "go test ./...\n          go build .",
        "go test ./...\r# extra",
    ] {
        let mut bad = files;
        let content = workflow.replace("          go test ./...", &format!("          {unknown}"));
        bad[4].1 = &content;
        let invalid = Fixture::new(&bad);
        let snapshot = invalid.files();
        assert!(discover_canonical_migration(&invalid.root).is_err());
        assert_eq!(snapshot, invalid.files());
    }
}

fn check_distribution(
    fixture: &Fixture,
    plan: &OnboardingProposal,
    before: &BTreeMap<String, Vec<u8>>,
    after: &BTreeMap<String, Vec<u8>>,
) {
    let (distribution, report) =
        fortress_core::bootstrap::canonical_go_distribution(&fixture.root, plan.digest()).unwrap();
    assert_eq!(distribution.files(), before);
    assert_eq!(report["matches_original"], true);
    assert_eq!(&fixture.files(), after);
}
