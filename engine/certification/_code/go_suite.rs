//! Bounded normalization of pinned Go 1.22 `go test -json` execution output.
//!
//! This reader checks report structure against an independently selected package
//! and top-level test inventory. Governed source bindings can be reconciled
//! with native results, but this reader does not authenticate the Go process.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::{self, Display, Formatter};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::program_semantics::go_observation::GoSelectedTestInventory;

const MAX_BYTES: usize = 32 * 1024 * 1024;
const MAX_EVENTS: usize = 100_000;

/// One independently observed top-level Go test declaration.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct GoTestIdentity {
    package: String,
    name: String,
}

impl GoTestIdentity {
    /// Constructs a native package and top-level test name.
    #[must_use]
    pub fn new(package: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            package: package.into(),
            name: name.into(),
        }
    }

    /// Native import path selected for execution.
    #[must_use]
    pub fn package(&self) -> &str {
        &self.package
    }

    /// Top-level Go test name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }
}

/// Reported terminal outcome; missing and skipped members never prove execution.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum GoTestOutcome {
    /// The native runner reported a pass.
    Pass,
    /// The top-level Test passed but a reported descendant skipped.
    PassWithSkippedSubtests,
    /// The native runner reported a failure.
    Fail,
    /// The native runner reported a skip.
    Skip,
    /// No terminal result was observed.
    Missing,
}

/// One normalized member and its native reported outcome.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GoTestResult {
    identity: GoTestIdentity,
    skipped_descendant: bool,
    outcome: GoTestOutcome,
}

impl GoTestResult {
    /// Selected native identity.
    #[must_use]
    pub fn identity(&self) -> &GoTestIdentity {
        &self.identity
    }

    /// Result for the governed Test, including its observed subtests.
    #[must_use]
    pub fn verification_outcome(&self) -> GoTestOutcome {
        if self.outcome == GoTestOutcome::Pass && self.skipped_descendant {
            GoTestOutcome::PassWithSkippedSubtests
        } else {
            self.outcome
        }
    }

    /// Reported terminal result of the top-level Test itself.
    #[must_use]
    pub const fn outcome(&self) -> GoTestOutcome {
        self.outcome
    }
}

/// Structurally checked native report, still unauthenticated.
#[derive(Clone, Debug)]
pub struct GoSuiteObservation {
    subtests: BTreeSet<(String, String)>,
    payload_digest: String,
    packages: Vec<(String, GoTestOutcome)>,
    tests: Vec<GoTestResult>,
    complete: bool,
    fresh: bool,
    passed: bool,
}

impl GoSuiteObservation {
    /// Exact raw Go output identity.
    #[must_use]
    pub fn payload_digest(&self) -> &str {
        &self.payload_digest
    }

    /// Sorted selected package outcomes.
    #[must_use]
    pub fn packages(&self) -> &[(String, GoTestOutcome)] {
        &self.packages
    }

    /// Sorted independently selected top-level test outcomes.
    #[must_use]
    pub fn tests(&self) -> &[GoTestResult] {
        &self.tests
    }

    /// Every selected package and top-level test has a terminal result.
    #[must_use]
    pub const fn complete(&self) -> bool {
        self.complete
    }

    /// Every control event carried a timestamp; absent times indicate possible cached results.
    #[must_use]
    pub const fn fresh(&self) -> bool {
        self.fresh
    }

    /// The complete fresh report, child tests and process outcome all passed.
    /// This is a structural report conclusion, not authenticated execution proof.
    #[must_use]
    pub const fn passed(&self) -> bool {
        self.passed
    }
}

/// Malformed or contradictory native reporting, distinct from a valid failed test.
#[derive(Debug)]
pub enum GoSuiteError {
    /// Raw report or selected inventory exceeds the admitted bound.
    ResourceLimit,
    /// A report line, selected identity, event sequence or process claim is invalid.
    Invalid(&'static str),
}

impl Display for GoSuiteError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::ResourceLimit => formatter.write_str("Go test report resource limit"),
            Self::Invalid(detail) => write!(formatter, "invalid Go test report: {detail}"),
        }
    }
}

impl Error for GoSuiteError {}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Action {
    Start,
    Run,
    Pause,
    Cont,
    Pass,
    Fail,
    Skip,
    Output,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct Event {
    time: Option<String>,
    action: Action,
    package: String,
    test: Option<String>,
    elapsed: Option<f64>,
    output: Option<String>,
    failed_build: Option<String>,
}

#[derive(Default, Clone, Copy, Eq, PartialEq)]
enum RunPhase {
    #[default]
    Pending,
    Running,
    Paused,
    Finished(GoTestOutcome),
}

#[derive(Default)]
struct State {
    phase: RunPhase,
    skipped_descendant: bool,
    failed_descendant: bool,
}

impl State {
    fn terminal(&self) -> Option<GoTestOutcome> {
        if let RunPhase::Finished(outcome) = self.phase {
            Some(outcome)
        } else {
            None
        }
    }
}

pub(crate) fn valid_package(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 1024
        && !value.starts_with('/')
        && !value.ends_with('/')
        && value
            .split('/')
            .all(|segment| !segment.is_empty() && segment != "." && segment != "..")
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'/' | b'~'))
}

pub(crate) fn valid_test(value: &str) -> bool {
    let Some(suffix) = value.strip_prefix("Test") else {
        return false;
    };
    value.len() <= 1024
        && !value.contains('/')
        && suffix
            .chars()
            .next()
            .is_none_or(|first| !first.is_lowercase())
        && value.chars().all(|c| c == '_' || c.is_alphanumeric())
}

fn start(state: &mut State) -> Result<(), GoSuiteError> {
    if state.phase != RunPhase::Pending {
        return Err(GoSuiteError::Invalid("duplicate run/start"));
    }
    state.phase = RunPhase::Running;
    Ok(())
}

fn terminal(state: &mut State, outcome: GoTestOutcome) -> Result<(), GoSuiteError> {
    if state.failed_descendant && outcome != GoTestOutcome::Fail {
        return Err(GoSuiteError::Invalid(
            "failed subtest without failed parent",
        ));
    }
    if state.phase != RunPhase::Running {
        return Err(GoSuiteError::Invalid("terminal event without one open run"));
    }
    state.phase = RunPhase::Finished(outcome);
    Ok(())
}
fn observe_test_event(
    name: &str,
    package: &str,
    action: Action,
    tests: &mut BTreeMap<(String, String), State>,
    children: &mut BTreeMap<(String, String), State>,
) -> Result<(), GoSuiteError> {
    let root = name.split('/').next().unwrap_or("");
    let root_state = tests
        .get_mut(&(package.to_owned(), root.to_owned()))
        .filter(|_| valid_test(root))
        .ok_or(GoSuiteError::Invalid("test absent from source inventory"))?;
    let state = if name == root {
        root_state
    } else {
        if name.len() > 1024 || name.len() == root.len() + 1 || name.chars().any(char::is_control) {
            return Err(GoSuiteError::Invalid("invalid subtest name"));
        }
        // A slash can be part of a user-supplied subtest label. Only
        // the independently selected top-level name identifies a binding.
        if root_state.phase != RunPhase::Running {
            return Err(GoSuiteError::Invalid("subtest outside selected Test run"));
        }
        root_state.skipped_descendant |= matches!(action, Action::Skip);
        root_state.failed_descendant |= matches!(action, Action::Fail);
        children
            .entry((package.to_owned(), name.to_owned()))
            .or_default()
    };
    match action {
        Action::Run => start(state)?,
        Action::Pass => terminal(state, GoTestOutcome::Pass)?,
        Action::Fail => terminal(state, GoTestOutcome::Fail)?,
        Action::Skip => terminal(state, GoTestOutcome::Skip)?,
        Action::Pause if state.phase == RunPhase::Running => state.phase = RunPhase::Paused,
        Action::Cont if state.phase == RunPhase::Paused => state.phase = RunPhase::Running,
        Action::Output if matches!(state.phase, RunPhase::Running | RunPhase::Paused) => {}
        _ => return Err(GoSuiteError::Invalid("invalid test event sequence")),
    }
    Ok(())
}

fn check_inventory(
    raw: &[u8],
    expected_packages: &[String],
    expected_tests: &[GoTestIdentity],
) -> Result<(), GoSuiteError> {
    if raw.len() > MAX_BYTES
        || expected_packages.len() > MAX_EVENTS
        || expected_tests.len() > MAX_EVENTS
    {
        return Err(GoSuiteError::ResourceLimit);
    }
    if raw.is_empty() || !raw.ends_with(b"\n") {
        return Err(GoSuiteError::Invalid(
            "missing complete newline-delimited report",
        ));
    }
    if !expected_packages.windows(2).all(|pair| pair[0] < pair[1])
        || !expected_tests.windows(2).all(|pair| pair[0] < pair[1])
        || expected_packages
            .iter()
            .any(|package| !valid_package(package))
        || expected_tests.iter().any(|test| {
            !valid_test(&test.name) || expected_packages.binary_search(&test.package).is_err()
        })
    {
        return Err(GoSuiteError::Invalid("noncanonical selected inventory"));
    }
    Ok(())
}

/// Checks a native Go 1.22 JSON stream against independent package and test inventories.
///
/// The caller must separately prove the executable, `go test -json -count=1`
/// invocation, exact source bracket, and mapping to governed Test IDs.
///
/// # Errors
/// Refuses oversized, malformed, unknown, contradictory or out-of-order events.
pub fn observe_go_test_json(
    raw: &[u8],
    expected_packages: &[String],
    expected_tests: &[GoTestIdentity],
    exit_code: i32,
) -> Result<GoSuiteObservation, GoSuiteError> {
    observe_package_events(
        raw,
        expected_packages,
        expected_tests,
        exit_code,
        &BTreeSet::new(),
    )
}

fn check_event_fields(event: &Event) -> Result<(), GoSuiteError> {
    if event.failed_build.is_some()
        || event
            .elapsed
            .is_some_and(|elapsed| !elapsed.is_finite() || elapsed < 0.0)
        || event.output.is_some() != matches!(event.action, Action::Output)
        || event.test.as_deref().is_some_and(str::is_empty)
    {
        return Err(GoSuiteError::Invalid("contradictory event fields"));
    }
    Ok(())
}

fn observe_package_events(
    raw: &[u8],
    expected_packages: &[String],
    expected_tests: &[GoTestIdentity],
    exit_code: i32,
    without_tests: &BTreeSet<&str>,
) -> Result<GoSuiteObservation, GoSuiteError> {
    check_inventory(raw, expected_packages, expected_tests)?;
    let mut packages = expected_packages
        .iter()
        .map(|name| (name.as_str(), State::default()))
        .collect::<BTreeMap<_, _>>();
    let mut tests = expected_tests
        .iter()
        .map(|test| ((test.package.clone(), test.name.clone()), State::default()))
        .collect::<BTreeMap<_, _>>();
    let mut children = BTreeMap::<(String, String), State>::new();
    let mut fresh = true;
    let mut event_count = 0_usize;
    for line in raw[..raw.len() - 1].split(|b| *b == b'\n') {
        event_count += 1;
        if event_count > MAX_EVENTS {
            return Err(GoSuiteError::ResourceLimit);
        }
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        crate::wire::reject_duplicate_json_keys_bytes(line)
            .map_err(|_| GoSuiteError::Invalid("duplicate or malformed JSON key"))?;
        let event: Event = serde_json::from_slice(line)
            .map_err(|_| GoSuiteError::Invalid("invalid Go 1.22 event"))?;
        let package = packages
            .get_mut(event.package.as_str())
            .ok_or(GoSuiteError::Invalid("unselected package event"))?;
        check_event_fields(&event)?;
        if !matches!(event.action, Action::Output)
            && event.time.as_deref().is_none_or(str::is_empty)
        {
            fresh = false;
        }
        let Some(name) = event.test else {
            match event.action {
                Action::Start => start(package)?,
                Action::Pass => terminal(package, GoTestOutcome::Pass)?,
                Action::Fail => terminal(package, GoTestOutcome::Fail)?,
                Action::Skip => terminal(package, GoTestOutcome::Skip)?,
                Action::Output if package.phase == RunPhase::Running => {}
                _ => return Err(GoSuiteError::Invalid("invalid package event sequence")),
            }
            continue;
        };
        if package.phase != RunPhase::Running {
            return Err(GoSuiteError::Invalid("test event outside package run"));
        }
        observe_test_event(
            &name,
            &event.package,
            event.action,
            &mut tests,
            &mut children,
        )?;
    }
    let complete = packages.values().all(|state| state.terminal().is_some())
        && tests.values().all(|state| state.terminal().is_some())
        && children.values().all(|state| state.terminal().is_some());
    let passed = complete
        && fresh
        && exit_code == 0
        && packages.iter().all(|(name, state)| {
            let expected = if without_tests.contains(name) {
                GoTestOutcome::Skip
            } else {
                GoTestOutcome::Pass
            };
            state.terminal() == Some(expected)
        })
        && tests
            .values()
            .chain(children.values())
            .all(|state| state.terminal() == Some(GoTestOutcome::Pass));
    Ok(GoSuiteObservation {
        subtests: children.into_keys().collect(),
        payload_digest: format!("sha256:{:x}", Sha256::digest(raw)),
        packages: packages
            .into_iter()
            .map(|(name, state)| {
                (
                    name.to_owned(),
                    state.terminal().unwrap_or(GoTestOutcome::Missing),
                )
            })
            .collect(),
        tests: expected_tests
            .iter()
            .map(|identity| {
                let state = &tests[&(identity.package.clone(), identity.name.clone())];
                GoTestResult {
                    identity: identity.clone(),
                    outcome: state.terminal().unwrap_or(GoTestOutcome::Missing),
                    skipped_descendant: state.skipped_descendant,
                }
            })
            .collect(),
        complete,
        fresh,
        passed,
    })
}

/// Source fact retained beside the selected native test result.
#[derive(Clone, Debug, Eq, PartialEq)]
struct GoSelectedSource {
    identity: GoTestIdentity,
    path: String,
    source_digest: String,
    signature_start_byte: usize,
}

/// One governed ID proven adjacent to an independently selected Go Test.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GoGovernedTestBinding {
    id: String,
    identity: GoTestIdentity,
    path: String,
    source_digest: String,
    signature_start_byte: usize,
}

impl GoGovernedTestBinding {
    /// Constructs a binding only for an already source-verified governance fact.
    pub(crate) fn from_source(
        id: String,
        package: String,
        name: String,
        path: String,
        source_digest: String,
        signature_start_byte: usize,
    ) -> Self {
        Self {
            id,
            identity: GoTestIdentity::new(package, name),
            path,
            source_digest,
            signature_start_byte,
        }
    }

    /// Authored Fortress Test ID.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }
}

/// One governed Test ID and its structurally observed native outcome.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GoGovernedTestResult {
    binding: GoGovernedTestBinding,
    outcome: GoTestOutcome,
}

impl GoGovernedTestResult {
    /// Authored Fortress Test ID.
    #[must_use]
    pub fn id(&self) -> &str {
        self.binding.id()
    }

    /// Native package and Test name.
    #[must_use]
    pub fn native_identity(&self) -> &GoTestIdentity {
        &self.binding.identity
    }

    /// Governed outcome including observed subtests. Only Pass supports execution proof.
    #[must_use]
    pub const fn outcome(&self) -> GoTestOutcome {
        self.outcome
    }
}

/// Selected source, governed ID mapping and native report kept distinct.
#[derive(Clone, Debug)]
pub struct GoMappedSuiteObservation {
    subtests: BTreeSet<(String, String)>,
    mapping_digest: String,
    selection_digest: String,
    report_digest: String,
    tests: Vec<GoGovernedTestResult>,
    complete: bool,
    fresh: bool,
    passed: bool,
}

impl GoMappedSuiteObservation {
    /// First source-bound registration lacking distinct native execution
    /// evidence. An observed name alone never proves the callback passed.
    #[must_use]
    pub fn unaccounted_subtest(
        &self,
        inventories: &[GoSelectedTestInventory],
    ) -> Option<GoTestIdentity> {
        inventories.iter().find_map(|inventory| {
            let package = inventory.package_path();
            inventory
                .unaccounted_subtest(|name| {
                    self.subtests
                        .contains(&(package.to_owned(), name.to_owned()))
                })
                .map(|name| GoTestIdentity::new(package, &name))
        })
    }

    /// Digest of selected source and every governed ID association.
    #[must_use]
    pub fn mapping_digest(&self) -> &str {
        &self.mapping_digest
    }

    /// Existing selected-file identity, retained with its original recipe.
    #[must_use]
    pub fn selection_digest(&self) -> &str {
        &self.selection_digest
    }

    /// Raw Go JSON report identity.
    #[must_use]
    pub fn report_digest(&self) -> &str {
        &self.report_digest
    }

    /// Sorted governed IDs and their native reported outcomes.
    #[must_use]
    pub fn tests(&self) -> &[GoGovernedTestResult] {
        &self.tests
    }

    /// Every selected native package and Test had a terminal outcome.
    #[must_use]
    pub const fn complete(&self) -> bool {
        self.complete
    }

    /// Every native control event carried a timestamp.
    #[must_use]
    pub const fn fresh(&self) -> bool {
        self.fresh
    }

    /// Complete fresh structural report passed; process custody is not proven here.
    #[must_use]
    pub const fn passed(&self) -> bool {
        self.passed
    }
}

/// Structural native report paired with source-bound selected-file inventories.
/// Process custody, compilation, source bracketing and Test ID mapping remain
/// separate obligations at the host and Certification boundaries.
#[derive(Clone, Debug)]
pub struct GoSelectedSuiteObservation {
    selection_digest: String,
    selected_sources: Vec<GoSelectedSource>,
    report: GoSuiteObservation,
}

impl GoSelectedSuiteObservation {
    /// Deterministic identity of selected source and native file-list evidence.
    #[must_use]
    pub fn selection_digest(&self) -> &str {
        &self.selection_digest
    }

    /// Structurally checked native event report, still unauthenticated.
    #[must_use]
    pub const fn report(&self) -> &GoSuiteObservation {
        &self.report
    }
}

impl GoSelectedSuiteObservation {
    /// Reconciles authored Test IDs with exact selected Go source and JSON outcomes.
    ///
    /// This is a structural association. A host must still authenticate native
    /// list, compilation and execution processes and bracket unchanged source.
    ///
    /// # Errors
    /// Refuses absent, duplicate or altered source-to-native Test associations.
    pub fn reconcile_governed(
        &self,
        bindings: &[GoGovernedTestBinding],
    ) -> Result<GoMappedSuiteObservation, GoSuiteError> {
        if bindings.is_empty() || bindings.len() > MAX_EVENTS {
            return Err(GoSuiteError::Invalid(
                "empty or oversized governed Test mapping",
            ));
        }
        let selected = self
            .selected_sources
            .iter()
            .map(|source| (source.identity.clone(), source))
            .collect::<BTreeMap<_, _>>();
        let outcomes = self
            .report
            .tests()
            .iter()
            .map(|result| (result.identity().clone(), result.verification_outcome()))
            .collect::<BTreeMap<_, _>>();
        let mut seen_native = BTreeSet::new();
        let mut by_id = BTreeMap::new();
        for binding in bindings {
            if !binding.id.starts_with("T-")
                || crate::identity::StableId::parse(&binding.id).is_err()
            {
                return Err(GoSuiteError::Invalid("invalid governed Test ID"));
            }
            let source = selected
                .get(&binding.identity)
                .ok_or(GoSuiteError::Invalid("governed Test absent from selection"))?;
            if binding.path != source.path
                || binding.source_digest != source.source_digest
                || binding.signature_start_byte != source.signature_start_byte
            {
                return Err(GoSuiteError::Invalid("governed Test source differs"));
            }
            if !seen_native.insert(binding.identity.clone()) {
                return Err(GoSuiteError::Invalid(
                    "native Test has multiple governed IDs",
                ));
            }
            let outcome = *outcomes
                .get(&binding.identity)
                .ok_or(GoSuiteError::Invalid("governed Test result absent"))?;
            if by_id
                .insert(
                    binding.id.clone(),
                    GoGovernedTestResult {
                        binding: binding.clone(),
                        outcome,
                    },
                )
                .is_some()
            {
                return Err(GoSuiteError::Invalid("duplicate governed Test ID"));
            }
        }
        let mut hasher = Sha256::new();
        hasher.update(b"fortress-go-governed-suite-v1");
        hash_selection_text(&mut hasher, &self.selection_digest)?;
        let count = u64::try_from(by_id.len()).map_err(|_| GoSuiteError::ResourceLimit)?;
        hasher.update(count.to_be_bytes());
        for (id, result) in &by_id {
            let binding = &result.binding;
            for value in [
                id.as_str(),
                binding.identity.package(),
                binding.identity.name(),
                binding.path.as_str(),
                binding.source_digest.as_str(),
            ] {
                hash_selection_text(&mut hasher, value)?;
            }
            let offset = u64::try_from(binding.signature_start_byte)
                .map_err(|_| GoSuiteError::ResourceLimit)?;
            hasher.update(offset.to_be_bytes());
        }
        let digest = hasher.finalize();
        Ok(GoMappedSuiteObservation {
            subtests: self.report.subtests.clone(),
            mapping_digest: format!("sha256:{digest:x}"),
            selection_digest: self.selection_digest.clone(),
            report_digest: self.report.payload_digest().into(),
            tests: by_id.into_values().collect(),
            complete: self.report.complete(),
            fresh: self.report.fresh(),
            passed: self.report.passed(),
        })
    }
}

fn hash_selection_text(hasher: &mut Sha256, text: &str) -> Result<(), GoSuiteError> {
    let length = u64::try_from(text.len()).map_err(|_| GoSuiteError::ResourceLimit)?;
    hasher.update(length.to_be_bytes());
    hasher.update(text.as_bytes());
    Ok(())
}

/// Reconciles a Go JSON report against source-bound, native-selected tests.
///
/// Every package inventory must come from the separately verified exact source
/// observer and native selected-file reconciliation. The caller must establish
/// complete workspace package selection, authenticate the actual Go processes,
/// prove test compilation, bracket unchanged source, and reconcile governed
/// source bindings before these facts can support Certification.
///
/// # Errors
/// Refuses duplicate, unsorted, oversized, or report-inconsistent inventories.
pub fn observe_go_test_json_from_selected_sources(
    raw: &[u8],
    inventories: &[GoSelectedTestInventory],
    exit_code: i32,
) -> Result<GoSelectedSuiteObservation, GoSuiteError> {
    if inventories.is_empty() || inventories.len() > MAX_EVENTS {
        return Err(GoSuiteError::Invalid(
            "empty or oversized selected package set",
        ));
    }
    let packages = inventories
        .iter()
        .map(|inventory| inventory.package_path().to_owned())
        .collect::<Vec<_>>();
    if !packages.windows(2).all(|pair| pair[0] < pair[1]) {
        return Err(GoSuiteError::Invalid("selected package order or identity"));
    }
    let mut tests = Vec::new();
    let mut selected_sources = Vec::new();
    for inventory in inventories {
        for test in inventory.tests() {
            let identity = GoTestIdentity::new(inventory.package_path(), test.name());
            selected_sources.push(GoSelectedSource {
                identity: identity.clone(),
                path: test.path().into(),
                source_digest: test.source_digest().into(),
                signature_start_byte: test.signature_start_byte(),
            });
            tests.push(identity);
            if tests.len() > MAX_EVENTS {
                return Err(GoSuiteError::ResourceLimit);
            }
        }
    }
    let without_tests = inventories
        .iter()
        .filter(|inventory| !inventory.has_test_files())
        .map(GoSelectedTestInventory::package_path)
        .collect();
    let report = observe_package_events(raw, &packages, &tests, exit_code, &without_tests)?;
    if report.packages.iter().any(|(name, result)| {
        without_tests.contains(name.as_str()) && *result != GoTestOutcome::Skip
    }) {
        return Err(GoSuiteError::Invalid(
            "package without Test files lacks native skip",
        ));
    }
    Ok(GoSelectedSuiteObservation {
        selection_digest: selected_inventory_digest(inventories)?,
        selected_sources,
        report,
    })
}

/// Bind the suite to the exact admitted receipts, including helper-only Test files.
pub(crate) fn selected_inventory_digest(
    inventories: &[GoSelectedTestInventory],
) -> Result<String, GoSuiteError> {
    let profiled = inventories
        .iter()
        .any(|inventory| !inventory.profiles.is_empty());
    let mut hasher = Sha256::new();
    hasher.update(if profiled {
        b"fortress-go-selected-suite-v2"
    } else {
        b"fortress-go-selected-suite-v1"
    });
    for inventory in inventories {
        hash_selection_text(&mut hasher, inventory.package_path())?;
        hash_selection_text(&mut hasher, inventory.source_binding())?;
        hash_selection_text(&mut hasher, inventory.native_list_digest())?;
        if profiled {
            let count =
                u64::try_from(inventory.profiles.len()).map_err(|_| GoSuiteError::ResourceLimit)?;
            hasher.update(count.to_be_bytes());
            for profile in &inventory.profiles {
                hash_selection_text(&mut hasher, &profile.reference)?;
            }
        }
        let count =
            u64::try_from(inventory.tests().len()).map_err(|_| GoSuiteError::ResourceLimit)?;
        hasher.update(count.to_be_bytes());
        for test in inventory.tests() {
            hash_selection_text(&mut hasher, test.name())?;
            hash_selection_text(&mut hasher, test.path())?;
            hash_selection_text(&mut hasher, test.source_digest())?;
        }
        if let Some(hook) = inventory.test_main_hook() {
            hasher.update([1]);
            hash_selection_text(&mut hasher, hook.name())?;
            hash_selection_text(&mut hasher, hook.path())?;
            hash_selection_text(&mut hasher, hook.source_digest())?;
        } else {
            hasher.update([0]);
        }
    }
    let digest = hasher.finalize();
    Ok(format!("sha256:{digest:x}"))
}
