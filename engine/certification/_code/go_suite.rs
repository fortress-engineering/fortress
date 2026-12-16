//! Bounded normalization of pinned Go 1.22 `go test -json` execution output.
//!
//! This reader checks report structure against an independently selected package
//! and top-level test inventory. It does not authenticate a process or map native
//! names to governed Test IDs; the caller's execution boundary must do both.

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt::{self, Display, Formatter};

use serde::Deserialize;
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
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GoTestOutcome {
    /// The native runner reported a pass.
    Pass,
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
    outcome: GoTestOutcome,
}

impl GoTestResult {
    /// Selected native identity.
    #[must_use]
    pub fn identity(&self) -> &GoTestIdentity {
        &self.identity
    }

    /// Reported terminal result.
    #[must_use]
    pub const fn outcome(&self) -> GoTestOutcome {
        self.outcome
    }
}

/// Structurally checked native report, still unauthenticated.
#[derive(Clone, Debug)]
pub struct GoSuiteObservation {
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

#[derive(Default)]
struct State {
    started: bool,
    terminal: Option<GoTestOutcome>,
}

fn valid_package(value: &str) -> bool {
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

fn valid_test(value: &str) -> bool {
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
    if state.started || state.terminal.is_some() {
        return Err(GoSuiteError::Invalid("duplicate run/start"));
    }
    state.started = true;
    Ok(())
}

fn terminal(state: &mut State, outcome: GoTestOutcome) -> Result<(), GoSuiteError> {
    if !state.started || state.terminal.replace(outcome).is_some() {
        return Err(GoSuiteError::Invalid("terminal event without one open run"));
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
        if event.failed_build.is_some()
            || event
                .elapsed
                .is_some_and(|elapsed| !elapsed.is_finite() || elapsed < 0.0)
            || event.output.is_some() != matches!(event.action, Action::Output)
            || event.test.as_deref().is_some_and(str::is_empty)
        {
            return Err(GoSuiteError::Invalid("contradictory event fields"));
        }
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
                Action::Output if package.started && package.terminal.is_none() => {}
                _ => return Err(GoSuiteError::Invalid("invalid package event sequence")),
            }
            continue;
        };
        if !package.started || package.terminal.is_some() {
            return Err(GoSuiteError::Invalid("test event outside package run"));
        }
        let root = name.split('/').next().unwrap_or("");
        if !valid_test(root)
            || tests
                .get(&(event.package.clone(), root.to_owned()))
                .is_none()
        {
            return Err(GoSuiteError::Invalid("test absent from source inventory"));
        }
        let state = if name == root {
            tests
                .get_mut(&(event.package.clone(), root.to_owned()))
                .expect("checked test")
        } else {
            if name.len() > 1024 || name.split('/').any(str::is_empty) {
                return Err(GoSuiteError::Invalid("invalid subtest name"));
            }
            children
                .entry((event.package.clone(), name.clone()))
                .or_default()
        };
        match event.action {
            Action::Run => start(state)?,
            Action::Pass => terminal(state, GoTestOutcome::Pass)?,
            Action::Fail => terminal(state, GoTestOutcome::Fail)?,
            Action::Skip => terminal(state, GoTestOutcome::Skip)?,
            Action::Pause | Action::Cont | Action::Output
                if state.started && state.terminal.is_none() => {}
            _ => return Err(GoSuiteError::Invalid("invalid test event sequence")),
        }
    }
    let complete = packages.values().all(|state| state.terminal.is_some())
        && tests.values().all(|state| state.terminal.is_some())
        && children.values().all(|state| state.terminal.is_some());
    let passed = complete
        && fresh
        && exit_code == 0
        && packages
            .values()
            .chain(tests.values())
            .chain(children.values())
            .all(|state| state.terminal == Some(GoTestOutcome::Pass));
    Ok(GoSuiteObservation {
        payload_digest: format!("sha256:{:x}", Sha256::digest(raw)),
        packages: packages
            .into_iter()
            .map(|(name, state)| {
                (
                    name.to_owned(),
                    state.terminal.unwrap_or(GoTestOutcome::Missing),
                )
            })
            .collect(),
        tests: expected_tests
            .iter()
            .map(|identity| GoTestResult {
                identity: identity.clone(),
                outcome: tests
                    .get(&(identity.package.clone(), identity.name.clone()))
                    .and_then(|state| state.terminal)
                    .unwrap_or(GoTestOutcome::Missing),
            })
            .collect(),
        complete,
        fresh,
        passed,
    })
}

/// Structural native report paired with source-bound selected-file inventories.
/// Process custody, compilation, source bracketing and Test ID mapping remain
/// separate obligations at the host and Certification boundaries.
#[derive(Clone, Debug)]
pub struct GoSelectedSuiteObservation {
    selection_digest: String,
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
/// prove test compilation, bracket unchanged source, and map native names to
/// governed Test IDs before these facts can support Certification.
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
    let mut hasher = Sha256::new();
    hasher.update(b"fortress-go-selected-suite-v1");
    for inventory in inventories {
        hash_selection_text(&mut hasher, inventory.package_path())?;
        hash_selection_text(&mut hasher, inventory.source_binding())?;
        hash_selection_text(&mut hasher, inventory.native_list_digest())?;
        let count =
            u64::try_from(inventory.tests().len()).map_err(|_| GoSuiteError::ResourceLimit)?;
        hasher.update(count.to_be_bytes());
        for test in inventory.tests() {
            hash_selection_text(&mut hasher, test.name())?;
            hash_selection_text(&mut hasher, test.path())?;
            hash_selection_text(&mut hasher, test.source_digest())?;
            tests.push(GoTestIdentity::new(inventory.package_path(), test.name()));
            if tests.len() > MAX_EVENTS {
                return Err(GoSuiteError::ResourceLimit);
            }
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
    let report = observe_go_test_json(raw, &packages, &tests, exit_code)?;
    let digest = hasher.finalize();
    Ok(GoSelectedSuiteObservation {
        selection_digest: format!("sha256:{digest:x}"),
        report,
    })
}
