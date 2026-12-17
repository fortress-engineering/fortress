//! Source-bound Fortress metadata for native Go Test declarations.
//!
//! The pinned Go observer selects and locates declarations; this layer reads only
//! adjacent authored comments from the same exact source bytes. It does not
//! establish native compilation or execution.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::{self, Display, Formatter};

use sha2::{Digest, Sha256};

use crate::contract_coherency::{CcgObservedTestFact, CcgTestClassification};
use crate::identity::StableId;
use crate::program_semantics::go_observation::GoSelectedTestInventory;

/// One native Test declaration and its optional exact authored Fortress identity.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GoTestGovernanceFact {
    package: String,
    name: String,
    path: String,
    source_digest: String,
    signature_start_byte: usize,
    id: Option<String>,
    classification: Option<CcgTestClassification>,
    declared_requirement: Option<String>,
}

impl GoTestGovernanceFact {
    /// Selected native package import path.
    #[must_use]
    pub fn package(&self) -> &str {
        &self.package
    }

    /// Native top-level Test name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Snapshot-relative selected source file.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Exact selected source file identity.
    #[must_use]
    pub fn source_digest(&self) -> &str {
        &self.source_digest
    }

    /// Verified function signature byte position.
    #[must_use]
    pub const fn signature_start_byte(&self) -> usize {
        self.signature_start_byte
    }

    /// Source-bound mapping for the shared native suite reconciler.
    #[must_use]
    pub fn governed_binding(&self) -> Option<crate::go_suite::GoGovernedTestBinding> {
        Some(crate::go_suite::GoGovernedTestBinding::from_source(
            self.id.clone()?,
            self.package.clone(),
            self.name.clone(),
            self.path.clone(),
            self.source_digest.clone(),
            self.signature_start_byte,
        ))
    }

    /// Authored Fortress Test ID, if present beside this declaration.
    #[must_use]
    pub fn id(&self) -> Option<&str> {
        self.id.as_deref()
    }

    /// Authored requirement marker, if present beside this declaration.
    #[must_use]
    pub fn declared_requirement(&self) -> Option<&str> {
        self.declared_requirement.as_deref()
    }

    /// Shared CCG test fact only when governance metadata is complete.
    #[must_use]
    pub fn governed_fact(&self) -> Option<CcgObservedTestFact> {
        Some(CcgObservedTestFact::new(
            self.id.as_ref()?.clone(),
            self.path.clone(),
            self.name.clone(),
            self.classification?,
            self.declared_requirement.clone(),
        ))
    }
}

/// Invalid or stale source-to-governance association.
#[derive(Debug, Eq, PartialEq)]
pub enum GoTestGovernanceError {
    /// Package or Test selection is empty, duplicate or out of order.
    NoncanonicalInventory,
    /// A selected source file is absent or differs from the pinned observer.
    SourceMismatch(String),
    /// The verified declaration coordinate does not identify the declared Test.
    DeclarationMismatch(String),
    /// One declaration has ambiguous or invalid metadata.
    InvalidMarker(String),
    /// Two native tests claim one governed Test ID.
    DuplicateId(String),
}

impl Display for GoTestGovernanceError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoncanonicalInventory => formatter.write_str("noncanonical Go test inventory"),
            Self::SourceMismatch(path) => write!(formatter, "Go test source differs: {path}"),
            Self::DeclarationMismatch(path) => {
                write!(formatter, "Go test declaration differs: {path}")
            }
            Self::InvalidMarker(name) => write!(formatter, "invalid Go Test marker: {name}"),
            Self::DuplicateId(id) => write!(formatter, "duplicate Go Test ID: {id}"),
        }
    }
}

impl Error for GoTestGovernanceError {}

/// Observes authored Test IDs on independently selected native declarations.
///
/// The input inventories must already have passed source-bound Go worker and
/// native selected-file reconciliation. These facts are observations; CCG and
/// Certification must still validate ownership, Test/Requirement relationships,
/// and successful native execution against the exact snapshot.
///
/// # Errors
/// Refuses stale bytes, forged positions, malformed or duplicate identities,
/// and incomplete marker relationships.
pub fn observe_go_test_governance(
    inventories: &[GoSelectedTestInventory],
    files: &BTreeMap<String, Vec<u8>>,
) -> Result<Vec<GoTestGovernanceFact>, GoTestGovernanceError> {
    if inventories.is_empty()
        || inventories
            .windows(2)
            .any(|pair| pair[0].package_path() >= pair[1].package_path())
    {
        return Err(GoTestGovernanceError::NoncanonicalInventory);
    }
    let mut seen_ids = BTreeSet::new();
    let mut facts = Vec::new();
    for inventory in inventories {
        if inventory.package_path().is_empty()
            || inventory
                .tests()
                .windows(2)
                .any(|pair| pair[0].name() >= pair[1].name())
        {
            return Err(GoTestGovernanceError::NoncanonicalInventory);
        }
        for test in inventory.tests() {
            let bytes = files
                .get(test.path())
                .ok_or_else(|| GoTestGovernanceError::SourceMismatch(test.path().into()))?;
            let actual_digest = format!("sha256:{:x}", Sha256::digest(bytes));
            if actual_digest != test.source_digest() {
                return Err(GoTestGovernanceError::SourceMismatch(test.path().into()));
            }
            let source = std::str::from_utf8(bytes)
                .map_err(|_| GoTestGovernanceError::SourceMismatch(test.path().into()))?;
            let docs = adjacent_docs(
                source,
                test.signature_start_byte(),
                test.name(),
                test.path(),
            )?;
            let (id, classification, declared_requirement) = markers(&docs, test.name())?;
            if let Some(ref id) = id
                && !seen_ids.insert(id.clone())
            {
                return Err(GoTestGovernanceError::DuplicateId(id.clone()));
            }
            facts.push(GoTestGovernanceFact {
                package: inventory.package_path().into(),
                name: test.name().into(),
                path: test.path().into(),
                source_digest: test.source_digest().into(),
                signature_start_byte: test.signature_start_byte(),
                id,
                classification,
                declared_requirement,
            });
        }
    }
    Ok(facts)
}

fn adjacent_docs<'a>(
    source: &'a str,
    start: usize,
    name: &str,
    path: &str,
) -> Result<Vec<&'a str>, GoTestGovernanceError> {
    let invalid = || GoTestGovernanceError::DeclarationMismatch(path.into());
    if !source.is_char_boundary(start)
        || !source
            .get(start..)
            .is_some_and(|tail| tail.starts_with("func"))
    {
        return Err(invalid());
    }
    let tail = source[start + 4..].trim_start();
    if !tail
        .strip_prefix(name)
        .is_some_and(|remaining| remaining.starts_with('('))
    {
        return Err(invalid());
    }
    let prefix = &source[..start];
    let line_start = prefix.rfind('\n').map_or(0, |index| index + 1);
    if !prefix[line_start..].trim().is_empty() {
        return Err(invalid());
    }
    let mut docs = Vec::new();
    for line in prefix[..line_start].lines().rev() {
        let trimmed = line.trim_start();
        let Some(doc) = trimmed.strip_prefix("//") else {
            break;
        };
        docs.push(doc.trim());
    }
    docs.reverse();
    Ok(docs)
}

type TestMarkers = (
    Option<String>,
    Option<CcgTestClassification>,
    Option<String>,
);
fn markers(docs: &[&str], name: &str) -> Result<TestMarkers, GoTestGovernanceError> {
    let invalid = || GoTestGovernanceError::InvalidMarker(name.into());
    let ids = docs
        .iter()
        .flat_map(|line| line.split('`').enumerate())
        .filter(|(index, value)| index % 2 == 1 && value.starts_with("T-"))
        .map(|(_, value)| value)
        .collect::<BTreeSet<_>>();
    let id = match ids.len() {
        0 => None,
        1 => {
            let value = *ids.first().ok_or_else(invalid)?;
            StableId::parse(value).map_err(|_| invalid())?;
            Some(value.to_owned())
        }
        _ => return Err(invalid()),
    };
    let requirements = docs
        .iter()
        .filter_map(|line| line.strip_prefix("Fortress requirement: "))
        .collect::<Vec<_>>();
    let declared_requirement = match requirements.as_slice() {
        [] => None,
        [value] if id.is_some() => {
            StableId::parse(value).map_err(|_| invalid())?;
            Some((*value).to_owned())
        }
        _ => return Err(invalid()),
    };
    let infrastructure = docs.contains(&"Fortress classification: infrastructure");
    if infrastructure && declared_requirement.is_some() {
        return Err(invalid());
    }
    let classification = if infrastructure {
        if id.is_none() {
            return Err(invalid());
        }
        Some(CcgTestClassification::Infrastructure)
    } else if id.as_deref().is_some_and(|value| {
        [
            "T-ARCH-",
            "T-DEP-",
            "T-CONTRACT-",
            "T-REPO-",
            "T-STD-",
            "T-TEST-",
        ]
        .iter()
        .any(|prefix| value.starts_with(prefix))
    }) {
        Some(CcgTestClassification::Conformance)
    } else if id.is_some() {
        Some(CcgTestClassification::Behavioral)
    } else {
        None
    };
    Ok((id, classification, declared_requirement))
}

#[cfg(test)]
/// `T-GO-TEST-GOVERNANCE-001`
/// Fortress classification: infrastructure
#[test]
fn adjacent_go_test_markers_are_exact_and_unambiguous() {
    let name = "TestUse";
    let source = "// `T-AF-CERTIFICATION-0001-R01-001`\n// Fortress requirement: AF-CERTIFICATION-0001-R01\nfunc TestUse(t *testing.T) {}\n";
    let start = source.find("func TestUse").unwrap();
    let docs = adjacent_docs(source, start, name, "use_test.go").unwrap();
    let (id, class, requirement) = markers(&docs, name).unwrap();
    assert_eq!(id.as_deref(), Some("T-AF-CERTIFICATION-0001-R01-001"));
    assert_eq!(class, Some(CcgTestClassification::Behavioral));
    assert_eq!(requirement.as_deref(), Some("AF-CERTIFICATION-0001-R01"));
    let separated = source.replacen("\nfunc", "\n\nfunc", 1);
    let docs = adjacent_docs(
        &separated,
        separated.find("func TestUse").unwrap(),
        name,
        "use_test.go",
    )
    .unwrap();
    assert!(markers(&docs, name).unwrap().0.is_none());
    assert!(adjacent_docs(source, start + 1, name, "use_test.go").is_err());
    assert!(
        markers(
            &[
                "`T-AF-CERTIFICATION-0001-R01-001`",
                "`T-AF-CERTIFICATION-0001-R01-002`"
            ],
            name
        )
        .is_err()
    );
    assert!(markers(&["Fortress requirement: AF-CERTIFICATION-0001-R01"], name).is_err());
    assert!(markers(&["`T-invalid`"], name).is_err());
}

#[cfg(test)]
fn check_governed_results(inventory: &GoSelectedTestInventory, facts: &[GoTestGovernanceFact]) {
    let package = "fixture.local/sample";
    let mut events = [
        format!(r#"{{"Time":"2026-12-16T00:00:00Z","Action":"start","Package":"{package}"}}"#),
        format!(
            r#"{{"Time":"2026-12-16T00:00:01Z","Action":"run","Package":"{package}","Test":"TestA"}}"#
        ),
        format!(
            r#"{{"Time":"2026-12-16T00:00:02Z","Action":"pass","Package":"{package}","Test":"TestA"}}"#
        ),
        format!(
            r#"{{"Time":"2026-12-16T00:00:03Z","Action":"run","Package":"{package}","Test":"TestB"}}"#
        ),
        format!(
            r#"{{"Time":"2026-12-16T00:00:04Z","Action":"pass","Package":"{package}","Test":"TestB"}}"#
        ),
        format!(r#"{{"Time":"2026-12-16T00:00:05Z","Action":"pass","Package":"{package}"}}"#),
    ];
    let report = events.join("\n") + "\n";
    let selected = crate::go_suite::observe_go_test_json_from_selected_sources(
        report.as_bytes(),
        std::slice::from_ref(inventory),
        0,
    )
    .unwrap();
    let bindings = facts
        .iter()
        .filter_map(GoTestGovernanceFact::governed_binding)
        .collect::<Vec<_>>();
    let mapped = selected.reconcile_governed(&bindings).unwrap();
    assert!(mapped.complete() && mapped.fresh() && mapped.passed());
    assert_eq!(mapped.tests().len(), 2);
    assert!(
        mapped
            .tests()
            .iter()
            .all(|test| test.outcome() == crate::go_suite::GoTestOutcome::Pass)
    );
    assert_eq!(mapped.selection_digest(), selected.selection_digest());
    let forged_path = crate::go_suite::GoGovernedTestBinding::from_source(
        facts[0].id().unwrap().into(),
        facts[0].package().into(),
        facts[0].name().into(),
        "foreign_test.go".into(),
        facts[0].source_digest().into(),
        facts[0].signature_start_byte(),
    );
    assert!(selected.reconcile_governed(&[forged_path]).is_err());
    let forged_position = crate::go_suite::GoGovernedTestBinding::from_source(
        facts[0].id().unwrap().into(),
        facts[0].package().into(),
        facts[0].name().into(),
        facts[0].path().into(),
        facts[0].source_digest().into(),
        facts[0].signature_start_byte() + 1,
    );
    assert!(selected.reconcile_governed(&[forged_position]).is_err());
    assert!(
        selected
            .reconcile_governed(&[bindings[0].clone(), bindings[0].clone()])
            .is_err()
    );
    let reversed = bindings.into_iter().rev().collect::<Vec<_>>();
    assert_eq!(
        mapped.mapping_digest(),
        selected
            .reconcile_governed(&reversed)
            .unwrap()
            .mapping_digest()
    );
    events[4] = format!(
        r#"{{"Time":"2026-12-16T00:00:04Z","Action":"skip","Package":"{package}","Test":"TestB"}}"#
    );
    let skipped = crate::go_suite::observe_go_test_json_from_selected_sources(
        (events.join("\n") + "\n").as_bytes(),
        std::slice::from_ref(inventory),
        0,
    )
    .unwrap()
    .reconcile_governed(&reversed)
    .unwrap();
    assert!(!skipped.passed());
    assert_eq!(
        skipped.tests()[1].outcome(),
        crate::go_suite::GoTestOutcome::Skip
    );
}

#[cfg(test)]
/// `T-GO-TEST-GOVERNANCE-002`
/// Fortress classification: infrastructure
#[test]
fn selected_go_tests_require_current_source_and_unique_governed_ids() {
    use crate::program_semantics::go_observation::test_selected_inventory;

    let path = "sample_test.go";
    let source = b"package sample
import \"testing\"
// `T-AF-CERTIFICATION-0001-R01-001`
// Fortress requirement: AF-CERTIFICATION-0001-R01
func TestA(t *testing.T) {}

// `T-AF-CERTIFICATION-0001-R01-002`
func TestB(t *testing.T) {}
";
    let text = std::str::from_utf8(source).unwrap();
    let first = text.find("func TestA").unwrap();
    let second = text.find("func TestB").unwrap();
    let inventory = test_selected_inventory(
        "fixture.local/sample",
        &[
            ("TestA", path, source, first),
            ("TestB", path, source, second),
        ],
    );
    let mut files = BTreeMap::from([(path.to_owned(), source.to_vec())]);
    let facts = observe_go_test_governance(std::slice::from_ref(&inventory), &files).unwrap();
    assert_eq!(facts.len(), 2);
    assert_eq!(facts[0].id(), Some("T-AF-CERTIFICATION-0001-R01-001"));
    assert_eq!(
        facts[0].declared_requirement(),
        Some("AF-CERTIFICATION-0001-R01")
    );
    assert!(facts[0].governed_fact().is_some());
    assert_eq!(facts[1].id(), Some("T-AF-CERTIFICATION-0001-R01-002"));
    assert_eq!(facts[1].declared_requirement(), None);

    check_governed_results(&inventory, &facts);

    files.get_mut(path).unwrap().push(b' ');
    assert!(matches!(
        observe_go_test_governance(std::slice::from_ref(&inventory), &files),
        Err(GoTestGovernanceError::SourceMismatch(_))
    ));
    let duplicate = text.replace("R01-002", "R01-001");
    let duplicate_inventory = test_selected_inventory(
        "fixture.local/sample",
        &[
            ("TestA", path, duplicate.as_bytes(), first),
            ("TestB", path, duplicate.as_bytes(), second),
        ],
    );
    let files = BTreeMap::from([(path.to_owned(), duplicate.into_bytes())]);
    assert!(matches!(
        observe_go_test_governance(&[duplicate_inventory], &files),
        Err(GoTestGovernanceError::DuplicateId(_))
    ));
    let forged = test_selected_inventory(
        "fixture.local/sample",
        &[("TestA", path, source, first + 1)],
    );
    let files = BTreeMap::from([(path.to_owned(), source.to_vec())]);
    assert!(matches!(
        observe_go_test_governance(&[forged], &files),
        Err(GoTestGovernanceError::DeclarationMismatch(_))
    ));
    assert!(matches!(
        observe_go_test_governance(&[inventory.clone(), inventory], &files),
        Err(GoTestGovernanceError::NoncanonicalInventory)
    ));
}
