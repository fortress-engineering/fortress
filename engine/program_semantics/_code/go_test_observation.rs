//! Exact test declaration observations in a separately pinned Go build context.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::build_selection::{Disposition, GoBuildRequest, admit_go_build};
use super::{
    Context, ExactClosedPackage, GoBuildContext, GoBuildTestMode, GoCollectorPin,
    GoObservationError, MAX_RECORDS, Span, display_name, sha256,
};
use crate::wire::parse_strict_json_bytes;

const PRODUCER: &str = "fortress.go-test-declarations@0.1.0";
const LIMITATIONS: [&str; 5] = [
    "DECLARATIONS_AND_DIRECT_TEST_IMPORT_SITES_ONLY",
    "NO_PACKAGE_COMPILATION_OR_RUNNER_VALIDATION",
    "NO_TEST_EXECUTION_COVERAGE_OR_VERIFICATION_RELATIONSHIPS",
    "NO_BENCHMARK_FUZZ_EXAMPLE_OR_DYNAMIC_SUBTEST_DISCOVERY",
    "NONSTANDARD_TEST_FRAMEWORKS_AND_TYPE_ALIASES_NOT_RESOLVED",
];

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum TestStatus {
    DeclarationsObserved,
    InvalidRequest,
    InvalidSource,
    Unsupported,
    ResourceLimit,
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum PackageRole {
    Production,
    InternalTest,
    ExternalTest,
    UnresolvedTestPackage,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct TestFile {
    path: String,
    sha256: String,
    native_match: Option<bool>,
    disposition: Disposition,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    generated: Option<bool>,
    package_name: Option<String>,
    package_role: Option<PackageRole>,
    package_span: Option<Span>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    source_declarations: Option<Vec<TestSourceDeclaration>>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TestSourceDeclaration {
    pub(crate) name: String,
    pub(crate) kind: String,
    pub(crate) exported: bool,
    pub(super) span: Span,
    #[serde(skip_serializing_if = "Option::is_none")]
    body: Option<Span>,
}

impl TestSourceDeclaration {
    pub(crate) fn line(&self) -> usize {
        self.span.start_line
    }
    pub(crate) fn has_body(&self) -> bool {
        self.body.is_some()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct GoTestSourceProfile {
    pub(crate) generated: bool,
    pub(super) functions_only: bool,
    pub(super) body_ref: Option<String>,
    pub(super) bodies: BTreeMap<usize, TestBodyEvidence>,
    pub(super) storage: BTreeMap<Span, String>,
    pub(crate) external: bool,
    pub(crate) path: String,
    pub(crate) digest: String,
    pub(crate) reference: String,
    pub(crate) declarations: Vec<TestSourceDeclaration>,
    pub(crate) imports: Vec<(String, String, usize)>,
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum TestKind {
    Test,
    TestMainHook,
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum TestDisposition {
    DirectStandardSignature,
    InvalidSignature,
    ParameterImportUnresolved,
    ParameterImportMismatch,
    ExternalBodyUnobserved,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ParameterWitness {
    qualifier: String,
    qualifier_span: Span,
    type_name_span: Span,
    import_path_span: Span,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct TestDeclaration {
    name: String,
    kind: TestKind,
    disposition: TestDisposition,
    span: Span,
    signature_span: Span,
    parameter: Option<ParameterWitness>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct TestImport {
    path: String,
    span: Span,
    package_role: PackageRole,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct TestResponse {
    schema_version: u16,
    producer: String,
    go_toolchain: String,
    request_sha256: String,
    context_sha256: Option<String>,
    context: Option<Context>,
    build_context: Option<GoBuildContext>,
    status: TestStatus,
    diagnostic: Option<String>,
    package_name: Option<String>,
    selection: Vec<TestFile>,
    test_declarations: Vec<TestDeclaration>,
    test_imports: Vec<TestImport>,
}

/// Exact source location of an import in a compiler-selected Go Test file.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GoSelectedTestImport {
    path: String,
    source_path: String,
    source_digest: String,
    start_byte: usize,
    end_byte: usize,
}

/// Native selected production file for the package that owns Test imports.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GoSelectedProductionFile {
    pub(crate) generated: bool,
    path: String,
    source_digest: String,
}

impl GoSelectedProductionFile {
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }
    #[must_use]
    pub fn source_digest(&self) -> &str {
        &self.source_digest
    }
}

impl GoSelectedTestImport {
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }
    #[must_use]
    pub fn source_path(&self) -> &str {
        &self.source_path
    }
    #[must_use]
    pub fn source_digest(&self) -> &str {
        &self.source_digest
    }
    #[must_use]
    pub const fn start_byte(&self) -> usize {
        self.start_byte
    }
    #[must_use]
    pub const fn end_byte(&self) -> usize {
        self.end_byte
    }
}

/// One source-bound direct native test declaration, before compiler validation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GoSelectedTest {
    name: String,
    path: String,
    source_digest: String,
    signature_start_byte: usize,
}

impl GoSelectedTest {
    /// Native top-level test name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Snapshot-relative source path.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Exact source file identity.
    #[must_use]
    pub fn source_digest(&self) -> &str {
        &self.source_digest
    }

    /// Verified byte position of the native top-level declaration.
    #[must_use]
    pub const fn signature_start_byte(&self) -> usize {
        self.signature_start_byte
    }
}

/// Source declarations reconciled with native selected-file metadata.
/// This does not authenticate the `go list` process or prove compilation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GoSelectedTestInventory {
    has_test_files: bool,
    package_path: String,
    source_binding: String,
    native_list_digest: String,
    tests: Vec<GoSelectedTest>,
    test_main_hook: Option<GoSelectedTest>,
    imports: Vec<GoSelectedTestImport>,
    production_files: Vec<GoSelectedProductionFile>,
    pub(crate) profiles: Vec<GoTestSourceProfile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TestFileEvidence {
    schema_version: u16,
    package: String,
    file: String,
    sha256: String,
    bodies: Vec<TestBodyEvidence>,
    #[serde(default)]
    functions_only: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct TestCallback {
    entry_label: Option<Span>,
    #[serde(skip)]
    bound_label: Option<String>,
    pub(super) parent: usize,
    pub(super) registration: usize,
    site: Span,
    extent: Span,
}

impl TestCallback {
    pub(super) fn declaration(&self) -> TestSourceDeclaration {
        TestSourceDeclaration {
            name: "func".into(),
            kind: "TEST_CALLBACK".into(),
            exported: false,
            span: self.site.clone(),
            body: Some(self.extent.clone()),
        }
    }

    fn bind(
        &mut self,
        text: &super::SourceText<'_>,
        path: &str,
        registrations: &mut BTreeMap<(usize, usize), usize>,
    ) -> Result<TestSourceDeclaration, GoObservationError> {
        let end = registrations
            .remove(&(self.parent, self.registration))
            .ok_or(GoObservationError::InvalidResponse)?;
        let file = path.rsplit('/').next();
        let block = text.span(&self.extent)?;
        if file != Some(&self.site.path)
            || file != Some(&self.extent.path)
            || self.site.start_byte <= self.registration
            || self.site.end_byte > self.extent.start_byte
            || self.extent.end_byte >= end
            || text.span(&self.site)? != "func"
            || !block.starts_with('{')
            || !block.ends_with('}')
        {
            return Err(GoObservationError::InvalidResponse);
        }
        if let Some(label) = &self.entry_label {
            let value = text
                .span(label)?
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .ok_or(GoObservationError::InvalidResponse)?;
            if file != Some(&label.path)
                || label.start_byte <= self.registration
                || label.end_byte >= self.site.start_byte
                || value.is_empty()
                || value.len() > 1024
                || !value
                    .bytes()
                    .all(|b| b.is_ascii_graphic() && !matches!(b, b'"' | b'\\'))
            {
                return Err(GoObservationError::InvalidResponse);
            }
            self.bound_label = Some(value.to_owned());
        }
        path.clone_into(&mut self.site.path);
        path.clone_into(&mut self.extent.path);
        Ok(self.declaration())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct TestBodyEvidence {
    main_run: Option<usize>,
    pub(super) callback: Option<TestCallback>,
    name: String,
    offset: usize,
    pub(super) signature: String,
    pub(super) receiver: Option<String>,
    pub(super) calls: Vec<TestCallEvidence>,
    #[serde(default)]
    pub(super) state_accesses: Vec<super::module_observation::StateAccess>,
    #[serde(default)]
    pub(super) scalar_leaf: bool,
    #[serde(default)]
    pub(super) conditional_returns: Vec<TestReturnPath>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct TestReturnPath {
    pub(super) parallel: Option<usize>,
    pub(super) predicate: usize,
    pub(super) result: bool,
}

impl TestFileEvidence {
    fn expected_version(&self, roots: usize) -> u16 {
        if self.bodies.iter().any(|b| {
            b.callback
                .as_ref()
                .is_some_and(|cb| cb.entry_label.is_some())
        }) {
            5
        } else if self.bodies.iter().any(|body| body.main_run.is_some()) {
            4
        } else if self.bodies.iter().any(TestBodyEvidence::parallel_guard) {
            3
        } else if roots == self.bodies.len() {
            1
        } else {
            2
        }
    }
}

impl TestBodyEvidence {
    pub(super) fn parallel_guard(&self) -> bool {
        self.conditional_returns
            .iter()
            .any(|p| p.parallel.is_some())
    }

    fn bind_calls(
        &mut self,
        extent: &Span,
        source: &[u8],
        lines: &[usize],
        positions: &mut BTreeSet<usize>,
    ) -> Result<(), GoObservationError> {
        for call in &mut self.calls {
            if call.offset <= extent.start_byte
                || call.offset >= extent.end_byte
                || source.get(call.offset) != Some(&b'(')
                || !positions.insert(call.offset)
                || !matches!(call.activation.as_str(), "ORDINARY" | "GO" | "DEFER")
                || call.package.is_some() != call.name.is_some()
                || call.receiver.is_some() && call.name.is_none()
                || call.name.as_ref().is_some_and(|name| !display_name(name))
                || call
                    .package
                    .as_ref()
                    .is_some_and(|p| p.is_empty() || p.len() > 4096)
                || call
                    .receiver
                    .as_ref()
                    .is_some_and(|r| r.is_empty() || r.len() > 2048)
            {
                return Err(GoObservationError::InvalidResponse);
            }
            call.line = lines.partition_point(|start| *start <= call.offset);
            call.column = 1 + call.offset - lines[call.line - 1];
        }
        Ok(())
    }

    fn valid_parallel_prefix(&self, path: &TestReturnPath) -> bool {
        let Some(site) = path.parallel else {
            return self
                .calls
                .first()
                .is_some_and(|first| first.offset == path.predicate);
        };
        let [pause, predicate, ..] = self.calls.as_slice() else {
            return false;
        };
        self.callback.is_some()
            && pause.offset == site
            && site < path.predicate
            && predicate.offset == path.predicate
            && pause.activation == "ORDINARY"
            && pause.package.as_deref() == Some("testing")
            && pause.receiver.as_deref() == Some("*testing.T")
            && pause.name.as_deref() == Some("Parallel")
    }

    fn valid_main_run(&self, site: usize) -> bool {
        let [run, rest @ ..] = self.calls.as_slice() else {
            return false;
        };
        self.name == "TestMain"
            && self.receiver.is_none()
            && self.callback.is_none()
            && !self.scalar_leaf
            && self.state_accesses.is_empty()
            && self.conditional_returns.is_empty()
            && run.offset == site
            && run.package.as_deref() == Some("testing")
            && run.receiver.as_deref() == Some("*testing.M")
            && run.name.as_deref() == Some("Run")
            && run.activation == "ORDINARY"
            && match rest {
                [] => true,
                [exit] => {
                    exit.activation == "ORDINARY"
                        && exit.package.as_deref() == Some("os")
                        && exit.name.as_deref() == Some("Exit")
                        && exit.receiver.is_none()
                }
                _ => false,
            }
    }

    fn verify_return_paths(&self) -> Result<(), GoObservationError> {
        if self.main_run.is_some_and(|site| !self.valid_main_run(site))
            || self.scalar_leaf
                && (!self.conditional_returns.is_empty()
                    || self.receiver.is_some()
                    || !self.state_accesses.is_empty())
            || self.conditional_returns.len() > 2
        {
            return Err(GoObservationError::InvalidResponse);
        }
        let mut results = BTreeSet::new();
        for path in &self.conditional_returns {
            if !results.insert(path.result)
                || self.receiver.is_some()
                || self.conditional_returns[0].predicate != path.predicate
                || self.conditional_returns[0].parallel != path.parallel
                || !self.valid_parallel_prefix(path)
                || !self.calls.iter().any(|c| {
                    c.offset == path.predicate
                        && c.activation == "ORDINARY"
                        && c.receiver.is_none()
                        && c.package.is_some()
                        && c.name.is_some()
                })
            {
                return Err(GoObservationError::InvalidResponse);
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct TestCallEvidence {
    pub(super) offset: usize,
    pub(super) activation: String,
    pub(super) package: Option<String>,
    pub(super) name: Option<String>,
    pub(super) receiver: Option<String>,
    #[serde(skip)]
    pub(super) line: usize,
    #[serde(skip)]
    pub(super) column: usize,
}

impl GoTestSourceProfile {
    pub(super) fn import_path(&self, package: &str) -> String {
        if self.external {
            format!("{package}_test")
        } else {
            package.to_owned()
        }
    }

    fn reconcile_bodies(
        &mut self,
        file: TestFileEvidence,
        source: &[u8],
    ) -> Result<(), GoObservationError> {
        let roots = file.bodies.iter().filter(|b| b.callback.is_none()).count();
        if file.schema_version != file.expected_version(roots)
            || file.sha256 != self.digest
            || sha256(source) != self.digest
            || roots != self.declarations.iter().filter(|d| d.has_body()).count()
        {
            return Err(GoObservationError::InvalidResponse);
        }
        self.functions_only = file.functions_only;
        if self.functions_only
            && self
                .declarations
                .iter()
                .any(|d| d.kind != "FUNCTION_DECLARATION" || d.name == "init" || !d.has_body())
        {
            return Err(GoObservationError::InvalidResponse);
        }
        let mut positions = BTreeSet::new();
        let text = super::SourceText::new(source)?;
        let lines = &text.line_starts;
        let mut previous_end = 0;
        let mut decls = self.declarations.iter().filter(|d| d.has_body());
        let mut registrations = BTreeMap::new();
        let mut siblings = BTreeMap::new();
        for mut body in file.bodies {
            let synthetic;
            let decl = if let Some(cb) = &mut body.callback {
                synthetic = cb.bind(&text, &self.path, &mut registrations)?;
                // An enclosing body cannot own operations inside its registered literal.
                if positions
                    .range(cb.site.start_byte..cb.extent.end_byte)
                    .next()
                    .is_some()
                    || siblings
                        .insert(cb.parent, cb.extent.end_byte)
                        .is_some_and(|end| end >= cb.registration)
                {
                    return Err(GoObservationError::InvalidResponse);
                }
                &synthetic
            } else {
                decls.next().ok_or(GoObservationError::InvalidResponse)?
            };
            let extent = decl
                .body
                .as_ref()
                .ok_or(GoObservationError::InvalidResponse)?;
            if body.name != decl.name
                || body.offset != decl.span.start_byte
                || !body.signature.starts_with("func")
                || body.signature.len() > 2048
                || body.receiver.is_some() != (decl.kind == "METHOD_DECLARATION")
                || body
                    .receiver
                    .as_ref()
                    .is_some_and(|r| r.is_empty() || r.len() > 2048)
            {
                return Err(GoObservationError::InvalidResponse);
            }
            body.bind_calls(extent, source, lines, &mut positions)?;
            body.verify_return_paths()?;
            let mut exits = BTreeSet::new();
            for access in &mut body.state_accesses {
                let base =
                    access.bind_test_site(&text, &decl.span, extent, body.receiver.as_deref())?;
                if access.receiver_stores.is_some()
                    || !positions.insert(access.field.start_byte)
                    || (access.receiver && access.root.start_byte < previous_end)
                    || (access.exit_bool.is_some() && !exits.insert(access.name.as_str()))
                {
                    return Err(GoObservationError::InvalidResponse);
                }
                if !access.receiver
                    && self
                        .storage
                        .insert(access.root.clone(), base.to_owned())
                        .is_some_and(|prior| prior != base)
                {
                    return Err(GoObservationError::InvalidResponse);
                }
            }
            if body.callback.is_none() {
                previous_end = extent.end_byte;
            }
            for c in &body.calls {
                if c.activation == "ORDINARY"
                    && c.package.as_deref() == Some("testing")
                    && c.name.as_deref() == Some("Run")
                    && c.receiver.as_deref() == Some("*testing.T")
                {
                    registrations.insert((body.offset, c.offset), extent.end_byte);
                }
            }
            if !positions.insert(body.offset) {
                return Err(GoObservationError::InvalidResponse);
            }
            self.bodies.insert(body.offset, body);
        }
        Ok(())
    }
}

impl GoSelectedTestInventory {
    /// Includes helper-only Test files even without runnable Test declarations.
    #[must_use]
    pub const fn has_test_files(&self) -> bool {
        self.has_test_files
    }

    /// Join host-controlled Go analysis output to the exact selected files and declarations.
    /// The supervisor must pin the driver and worker and isolate their output directory.
    ///
    /// # Errors
    /// Refuses extra, missing, duplicated, malformed or stale records and invalid call sites.
    pub fn with_compiler_test_bodies(
        selected: &[Self],
        reports: &[Vec<u8>],
        worker: &str,
        driver: &str,
        mut read: impl FnMut(&str) -> Result<Vec<u8>, GoObservationError>,
    ) -> Result<Vec<Self>, GoObservationError> {
        let mut files = BTreeMap::new();
        let mut count = 0;
        for raw in reports {
            if raw.len() > super::MAX_WIRE || files.len() >= super::MAX_FILES {
                return Err(GoObservationError::ResourceLimit);
            }
            let file: TestFileEvidence =
                parse_strict_json_bytes(raw).map_err(|_| GoObservationError::InvalidResponse)?;
            count += file
                .bodies
                .iter()
                .map(|b| 1 + b.calls.len() + b.state_accesses.len())
                .sum::<usize>();
            if count > MAX_RECORDS {
                return Err(GoObservationError::ResourceLimit);
            }
            let key = (file.package.clone(), file.file.clone());
            if files.insert(key, (file, sha256(raw))).is_some() {
                return Err(GoObservationError::InvalidResponse);
            }
        }
        let mut inventories = selected.to_vec();
        for inventory in &mut inventories {
            for profile in &mut inventory.profiles {
                let name = profile
                    .path
                    .rsplit('/')
                    .next()
                    .ok_or(GoObservationError::InvalidResponse)?;
                let key = (
                    profile.import_path(&inventory.package_path),
                    name.to_owned(),
                );
                let (file, hash) = files
                    .remove(&key)
                    .ok_or(GoObservationError::InvalidResponse)?;
                let source = read(&profile.path)?;
                profile.bodies.clear();
                profile.storage.clear();
                let version = file.schema_version;
                profile.reconcile_bodies(file, &source)?;
                profile.body_ref = Some(sha256(
                    format!("go-test-ssa-v{version}\0{worker}\0{driver}\0{hash}").as_bytes(),
                ));
            }
        }
        if !files.is_empty() {
            return Err(GoObservationError::InvalidResponse);
        }
        Ok(inventories)
    }
}

impl GoSelectedTestInventory {
    // A callback is relevant here only through an unbroken chain of
    // entry-block registrations rooted at an independently selected Test.
    pub(crate) fn unaccounted_subtest(
        &self,
        mut observed: impl FnMut(&str) -> bool,
    ) -> Option<String> {
        let selected = self
            .tests
            .iter()
            .map(|t| (t.path(), t.name()))
            .collect::<BTreeSet<_>>();
        for file in &self.profiles {
            let mut paths = BTreeMap::new();
            let mut seen = BTreeSet::new();
            for (&offset, body) in &file.bodies {
                if let Some(cb) = &body.callback {
                    let (Some(parent), Some(label)) = (paths.get(&cb.parent), &cb.bound_label)
                    else {
                        continue;
                    };
                    let path = format!("{parent}/{label}");
                    // The SDK may suffix duplicate names. A single event must
                    // never discharge two registrations with the same path.
                    if path.len() > 1024 || !observed(&path) || !seen.insert(path.clone()) {
                        return Some(path);
                    }
                    paths.insert(offset, path);
                } else if body.receiver.is_none()
                    && selected.contains(&(file.path.as_str(), body.name.as_str()))
                {
                    paths.insert(offset, body.name.clone());
                }
            }
        }
        None
    }

    /// Whether the package has no `TestMain` hook or the selected compiler
    /// proved that hook dispatches the original `testing.M` without filtering.
    #[must_use]
    pub fn test_main_preserves_selection(&self) -> bool {
        self.test_main_hook.as_ref().is_none_or(|hook| {
            self.profiles.iter().any(|file| {
                file.path == hook.path
                    && file.digest == hook.source_digest
                    && file.body_ref.is_some()
                    && file.bodies.values().any(|body| body.main_run.is_some())
            })
        })
    }

    /// Native import path, selected independently of report text.
    #[must_use]
    pub fn package_path(&self) -> &str {
        &self.package_path
    }

    /// Exact source-observer binding.
    #[must_use]
    pub fn source_binding(&self) -> &str {
        &self.source_binding
    }

    /// Raw native `go list -json` payload identity.
    #[must_use]
    pub fn native_list_digest(&self) -> &str {
        &self.native_list_digest
    }

    /// Sorted direct top-level test declarations.
    #[must_use]
    pub fn tests(&self) -> &[GoSelectedTest] {
        &self.tests
    }

    /// Direct `TestMain(*testing.M)` hook, which is not an ordinary test result.
    #[must_use]
    pub fn test_main_hook(&self) -> Option<&GoSelectedTest> {
        self.test_main_hook.as_ref()
    }

    /// Direct imports in selected internal and external Test files.
    #[must_use]
    pub fn imports(&self) -> &[GoSelectedTestImport] {
        &self.imports
    }

    /// Native selected source of this package's production target.
    #[must_use]
    pub fn production_files(&self) -> &[GoSelectedProductionFile] {
        &self.production_files
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct NativeGoList {
    import_path: String,
    name: Option<String>,
    #[serde(default)]
    go_files: Vec<String>,
    #[serde(default)]
    test_go_files: Vec<String>,
    #[serde(default)]
    x_test_go_files: Vec<String>,
    #[serde(default)]
    test_imports: Vec<String>,
    #[serde(default)]
    x_test_imports: Vec<String>,
    #[serde(default)]
    cgo_files: Vec<String>,
    #[serde(default)]
    incomplete: bool,
    error: Option<serde_json::Value>,
}

fn checked_native_files(actual: &[String], expected: &BTreeSet<String>) -> bool {
    actual.len() <= MAX_RECORDS
        && actual.windows(2).all(|pair| pair[0] < pair[1])
        && actual.iter().all(|name| {
            !name.is_empty()
                && name.strip_suffix(".go").is_some()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_'))
        })
        && actual.iter().eq(expected.iter())
}

/// Standalone read-only test declaration and file-selection observation.
///
/// Positive rows bind declaration syntax and an explicit testing import. They
/// do not supply compilation, runner, execution, coverage or verification facts.
#[derive(Serialize)]
pub struct GoNativeTestObservation {
    #[serde(rename = "$schema")]
    schema: &'static str,
    schema_version: u16,
    binding_sha256: String,
    response_sha256: String,
    provenance: serde_json::Value,
    observation: TestResponse,
    limitations: [&'static str; 5],
}

impl GoNativeTestObservation {
    /// True when the worker observed the same native toolchain and target context.
    #[must_use]
    pub fn matches_native_toolchain(&self, version: &str) -> bool {
        self.observation.context.as_ref().is_some_and(|context| {
            version
                == format!(
                    "go version {} {}/{}",
                    self.observation.go_toolchain, context.target_os, context.target_arch
                )
        })
    }

    /// Checks every observed source row against the exact current Snapshot bytes.
    /// This includes excluded files so a stale worker selection cannot be reused.
    #[must_use]
    pub fn matches_source_files(&self, files: &BTreeMap<String, Vec<u8>>) -> bool {
        !self.observation.selection.is_empty()
            && self.observation.selection.iter().all(|row| {
                files
                    .get(&row.path)
                    .is_some_and(|bytes| sha256(bytes) == row.sha256)
            })
    }

    fn selected_files(
        &self,
        native: &NativeGoList,
    ) -> Result<BTreeMap<&str, &TestFile>, GoObservationError> {
        let mut production = BTreeSet::new();
        let mut internal = BTreeSet::new();
        let mut external = BTreeSet::new();
        let mut files = BTreeMap::new();
        for file in &self.observation.selection {
            if file.disposition != Disposition::SelectedGoSource {
                continue;
            }
            let name = file.path.rsplit('/').next().unwrap_or("").to_owned();
            let group = match file.package_role {
                Some(PackageRole::Production) => &mut production,
                Some(PackageRole::InternalTest) => &mut internal,
                Some(PackageRole::ExternalTest) => &mut external,
                _ => return Err(GoObservationError::InvalidResponse),
            };
            if !group.insert(name) || files.insert(file.path.as_str(), file).is_some() {
                return Err(GoObservationError::InvalidResponse);
            }
        }
        if production.is_empty()
            && native.name.as_deref() != self.observation.package_name.as_deref()
        {
            return Err(GoObservationError::InvalidResponse);
        }
        if !checked_native_files(&native.go_files, &production)
            || !checked_native_files(&native.test_go_files, &internal)
            || !checked_native_files(&native.x_test_go_files, &external)
        {
            return Err(GoObservationError::InvalidResponse);
        }
        Ok(files)
    }
    fn selected_imports(
        &self,
        native: &NativeGoList,
        files: &BTreeMap<&str, &TestFile>,
    ) -> Result<Vec<GoSelectedTestImport>, GoObservationError> {
        let mut internal_imports = BTreeSet::new();
        let mut external_imports = BTreeSet::new();
        let mut imports = Vec::new();
        for import in &self.observation.test_imports {
            let file = files
                .get(import.span.path.as_str())
                .ok_or(GoObservationError::InvalidResponse)?;
            let role = file
                .package_role
                .ok_or(GoObservationError::InvalidResponse)?;
            if role != import.package_role
                || !matches!(role, PackageRole::InternalTest | PackageRole::ExternalTest)
                || import.path.is_empty()
                || import.path.len() > 1024
            {
                return Err(GoObservationError::InvalidResponse);
            }
            match role {
                PackageRole::InternalTest => {
                    internal_imports.insert(import.path.clone());
                }
                PackageRole::ExternalTest => {
                    external_imports.insert(import.path.clone());
                }
                _ => return Err(GoObservationError::InvalidResponse),
            }
            imports.push(GoSelectedTestImport {
                path: import.path.clone(),
                source_path: import.span.path.clone(),
                source_digest: file.sha256.clone(),
                start_byte: import.span.start_byte,
                end_byte: import.span.end_byte,
            });
        }
        if !native.test_imports.iter().eq(internal_imports.iter())
            || !native.x_test_imports.iter().eq(external_imports.iter())
        {
            return Err(GoObservationError::InvalidResponse);
        }
        imports.sort_by(|a, b| {
            a.source_path
                .cmp(&b.source_path)
                .then(a.start_byte.cmp(&b.start_byte))
        });
        if imports.windows(2).any(|pair| {
            pair[0].source_path == pair[1].source_path && pair[0].start_byte == pair[1].start_byte
        }) {
            return Err(GoObservationError::InvalidResponse);
        }
        Ok(imports)
    }

    /// Reconciles the source-bound observer with one package's native selected files.
    ///
    /// The caller must separately authenticate the pinned `go list -json PACKAGE`
    /// process and bracket unchanged source before using this as inventory input.
    /// Successful selection alone does not prove test compilation or execution.
    ///
    /// # Errors
    /// Refuses failed, malformed, foreign, incomplete, or mismatched native metadata
    /// and source declarations that cannot support an exact test inventory.
    pub fn reconcile_native_selected_files(
        &self,
        raw: &[u8],
        exit_code: i32,
    ) -> Result<GoSelectedTestInventory, GoObservationError> {
        if raw.len() > 32 * 1024 * 1024 {
            return Err(GoObservationError::ResourceLimit);
        }
        if exit_code != 0 || self.observation.status != TestStatus::DeclarationsObserved {
            return Err(GoObservationError::UnsupportedContext);
        }
        let native: NativeGoList =
            parse_strict_json_bytes(raw).map_err(|_| GoObservationError::InvalidResponse)?;
        let context = self
            .observation
            .context
            .as_ref()
            .ok_or(GoObservationError::InvalidResponse)?;
        if native.import_path != context.package_path
            || native.incomplete
            || native.error.is_some()
            || !native.cgo_files.is_empty()
        {
            return Err(GoObservationError::InvalidResponse);
        }
        let files = self.selected_files(&native)?;
        let imports = self.selected_imports(&native, &files)?;
        let mut tests = Vec::new();
        let mut test_main_hook = None;
        let mut production_files = self
            .observation
            .selection
            .iter()
            .filter(|file| {
                file.disposition == Disposition::SelectedGoSource
                    && file.package_role == Some(PackageRole::Production)
            })
            .map(|file| GoSelectedProductionFile {
                generated: file.generated == Some(true),
                path: file.path.clone(),
                source_digest: file.sha256.clone(),
            })
            .collect::<Vec<_>>();
        production_files.sort_by(|a, b| a.path.cmp(&b.path));
        for declaration in &self.observation.test_declarations {
            if declaration.disposition != TestDisposition::DirectStandardSignature {
                return Err(GoObservationError::UnsupportedContext);
            }
            let fact = GoSelectedTest {
                name: declaration.name.clone(),
                path: declaration.span.path.clone(),
                source_digest: files
                    .get(declaration.span.path.as_str())
                    .ok_or(GoObservationError::InvalidResponse)?
                    .sha256
                    .clone(),
                signature_start_byte: declaration.signature_span.start_byte,
            };
            match declaration.kind {
                TestKind::Test => tests.push(fact),
                TestKind::TestMainHook if test_main_hook.replace(fact).is_none() => {}
                TestKind::TestMainHook => return Err(GoObservationError::InvalidResponse),
            }
        }
        tests.sort_by(|a, b| a.name.cmp(&b.name).then(a.path.cmp(&b.path)));
        if tests.windows(2).any(|pair| pair[0].name == pair[1].name) {
            return Err(GoObservationError::UnsupportedContext);
        }
        Ok(GoSelectedTestInventory {
            has_test_files: !native.test_go_files.is_empty() || !native.x_test_go_files.is_empty(),
            profiles: self.selected_source_profiles()?,
            package_path: context.package_path.clone(),
            source_binding: self.binding_sha256.clone(),
            native_list_digest: sha256(raw),
            tests,
            test_main_hook,
            imports,
            production_files,
        })
    }

    fn selected_source_profiles(&self) -> Result<Vec<GoTestSourceProfile>, GoObservationError> {
        let receipt = sha256(
            &serde_json_canonicalizer::to_vec(self)
                .map_err(|_| GoObservationError::WireEncoding)?,
        );
        let mut profiles = BTreeMap::new();
        for (index, file) in self.observation.selection.iter().enumerate() {
            if let Some(declarations) = &file.source_declarations {
                profiles.insert(
                    &file.path,
                    GoTestSourceProfile {
                        generated: file.generated == Some(true),
                        functions_only: false,
                        body_ref: None,
                        bodies: BTreeMap::new(),
                        storage: BTreeMap::new(),
                        external: file.package_role == Some(PackageRole::ExternalTest),
                        path: file.path.clone(),
                        digest: file.sha256.clone(),
                        reference: format!("{receipt}#/observation/selection/{index}"),
                        declarations: declarations.clone(),
                        imports: Vec::new(),
                    },
                );
            }
        }
        for (index, import) in self.observation.test_imports.iter().enumerate() {
            if let Some(profile) = profiles.get_mut(&import.span.path) {
                profile.imports.push((
                    format!("{receipt}#/observation/test_imports/{index}"),
                    import.path.clone(),
                    import.span.start_line,
                ));
            }
        }
        Ok(profiles.into_values().collect())
    }
}

pub(crate) fn admit_go_tests<'a>(
    selection: ExactClosedPackage<'a>,
    pin: &'a GoCollectorPin<'a>,
    context: GoBuildContext,
) -> Result<GoBuildRequest<'a>, GoObservationError> {
    if context.test_mode != GoBuildTestMode::RequireSeparateTestContext
        || context.release_minor != 22
        || selection.go_version != "go1.22"
        || selection.target_arch != "amd64"
        || !matches!(pin.go_toolchain, "go1.22.12" | "go1.22.2")
    {
        return Err(GoObservationError::UnsupportedContext);
    }
    admit_go_build(selection, pin, context)
}

impl GoBuildRequest<'_> {
    pub(crate) fn verify_tests(
        &self,
        pin: &GoCollectorPin<'_>,
        stdout: &[u8],
    ) -> Result<GoNativeTestObservation, GoObservationError> {
        let line = self.base.verify_transport(pin, stdout)?;
        let response: TestResponse =
            parse_strict_json_bytes(line).map_err(|_| GoObservationError::InvalidResponse)?;
        if response.schema_version != 1
            || response.producer != PRODUCER
            || response.go_toolchain != pin.go_toolchain
            || response.request_sha256 != self.base.request_sha256
        {
            return Err(GoObservationError::InvalidResponse);
        }
        if response.context.is_none()
            && response.context_sha256.is_none()
            && response.build_context.is_none()
            && response.selection.is_empty()
            && response.test_declarations.is_empty()
            && response.test_imports.is_empty()
            && response.package_name.is_none()
            && matches!(
                response.diagnostic.as_deref(),
                Some("UNADMITTED_CUSTOM_BUILD_TAG" | "TEST_DECLARATION_CONTEXT_REQUIRED")
            )
        {
            return Err(GoObservationError::UnsupportedContext);
        }
        if response.context.as_ref() != Some(&self.base.context)
            || response.context_sha256.as_deref() != Some(self.base.context_sha256.as_str())
            || response.build_context.as_ref() != Some(&self.context)
            || response.selection.len() != self.base.context.source_inventory.len()
        {
            return Err(GoObservationError::InvalidResponse);
        }
        if response.test_declarations.len() > MAX_RECORDS
            || response.test_imports.len() > MAX_RECORDS
        {
            return Err(GoObservationError::ResourceLimit);
        }
        self.verify_test_files(&response)?;
        let binding =
            serde_json_canonicalizer::to_vec(&(PRODUCER, &self.base.binding_sha256, &self.context))
                .map_err(|_| GoObservationError::WireEncoding)?;
        Ok(GoNativeTestObservation {
            schema: "urn:fortress:derived:v1:go-native-test-declarations",
            schema_version: 1,
            binding_sha256: sha256(&binding),
            response_sha256: sha256(stdout),
            provenance: self.base.provenance.clone(),
            observation: response,
            limitations: LIMITATIONS,
        })
    }

    fn verify_test_profile<'a>(
        &self,
        row: &TestFile,
        mut end: usize,
        declarations: &'a [TestSourceDeclaration],
        functions: &mut BTreeMap<&'a Span, bool>,
    ) -> Result<(), GoObservationError> {
        for declaration in declarations {
            let name = &declaration.span;
            if name.path != row.path
                || name.start_byte < end
                || !display_name(&declaration.name)
                || declaration.name == "_"
                || self.base.span(name)? != declaration.name
            {
                return Err(GoObservationError::InvalidResponse);
            }
            end = name.end_byte;
            match declaration.kind.as_str() {
                "FUNCTION_DECLARATION" | "METHOD_DECLARATION" => {
                    if declaration.kind == "FUNCTION_DECLARATION" {
                        functions.insert(name, declaration.body.is_some());
                    }
                    if let Some(body) = &declaration.body {
                        let text = self.base.span(body)?;
                        if body.path != row.path
                            || body.start_byte < end
                            || !text.starts_with('{')
                            || !text.ends_with('}')
                        {
                            return Err(GoObservationError::InvalidResponse);
                        }
                        end = body.end_byte;
                    }
                }
                "TYPE_ALIAS"
                | "TYPE_STRUCT"
                | "TYPE_INTERFACE"
                | "TYPE_DEFINED_OTHER"
                | "CONSTANT_DECLARATION"
                | "VARIABLE_DECLARATION"
                    if declaration.body.is_none() => {}
                _ => return Err(GoObservationError::InvalidResponse),
            }
        }
        Ok(())
    }
    fn check_test_functions(
        answer: &TestResponse,
        profiled: &BTreeSet<&str>,
        functions: &BTreeMap<&Span, bool>,
    ) -> Result<(), GoObservationError> {
        for test in &answer.test_declarations {
            if profiled.contains(test.span.path.as_str())
                && functions.get(&test.span).is_none_or(|body| {
                    !body && test.disposition == TestDisposition::DirectStandardSignature
                })
            {
                return Err(GoObservationError::InvalidResponse);
            }
        }
        Ok(())
    }
    fn verify_test_files(&self, answer: &TestResponse) -> Result<(), GoObservationError> {
        let production = answer.package_name.as_deref();
        let observed = answer.status == TestStatus::DeclarationsObserved;
        let mut selected = BTreeMap::new();
        let mut first_production = None;
        let mut first_test_only = None;
        let mut profiled = BTreeSet::new();
        let mut functions = BTreeMap::new();
        let mut count = 0;
        for (row, source) in answer
            .selection
            .iter()
            .zip(&self.base.context.source_inventory)
        {
            if row.path != source.path || row.sha256 != source.sha256 || !valid_disposition(row) {
                return Err(GoObservationError::InvalidResponse);
            }
            if row.source_declarations.is_some()
                && (!observed
                    || row.disposition != Disposition::SelectedGoSource
                    || !row.path.ends_with("_test.go"))
            {
                return Err(GoObservationError::InvalidResponse);
            }
            if row.disposition != Disposition::SelectedGoSource {
                if observed && row.disposition != Disposition::ExcludedByNameOrConstraint {
                    return Err(GoObservationError::InvalidResponse);
                }
                continue;
            }
            let (Some(name), Some(role), Some(span)) = (
                row.package_name.as_deref(),
                row.package_role,
                row.package_span.as_ref(),
            ) else {
                return Err(GoObservationError::InvalidResponse);
            };
            if span.path != row.path || !display_name(name) || self.base.span(span)? != name {
                return Err(GoObservationError::InvalidResponse);
            }
            let expected_role = if row.path.ends_with("_test.go") {
                let base = name.strip_suffix("_test").unwrap_or(name);
                if observed
                    && (base.is_empty()
                        || base == "_"
                        || first_test_only.is_some_and(|first| first != base))
                {
                    return Err(GoObservationError::InvalidResponse);
                }
                first_test_only.get_or_insert(base);
                if Some(name) == production {
                    PackageRole::InternalTest
                } else if production.is_some_and(|base| name.strip_suffix("_test") == Some(base)) {
                    PackageRole::ExternalTest
                } else {
                    PackageRole::UnresolvedTestPackage
                }
            } else {
                first_production.get_or_insert(name);
                if observed && Some(name) != production {
                    return Err(GoObservationError::InvalidResponse);
                }
                PackageRole::Production
            };
            if role != expected_role || observed && role == PackageRole::UnresolvedTestPackage {
                return Err(GoObservationError::InvalidResponse);
            }
            if let Some(declarations) = &row.source_declarations {
                profiled.insert(row.path.as_str());
                count += declarations.len();
                if count > MAX_RECORDS {
                    return Err(GoObservationError::ResourceLimit);
                }
                self.verify_test_profile(row, span.end_byte, declarations, &mut functions)?;
            }
            selected.insert(row.path.as_str(), role);
        }
        if observed {
            if production != first_production.or(first_test_only) {
                return Err(GoObservationError::InvalidResponse);
            }
        } else if production != first_production {
            return Err(GoObservationError::InvalidResponse);
        }
        if !observed {
            if !answer.test_declarations.is_empty()
                || !answer.test_imports.is_empty()
                || !valid_package_diagnostic(answer.status, answer.diagnostic.as_deref())
            {
                return Err(GoObservationError::InvalidResponse);
            }
            return Ok(());
        }
        if answer.diagnostic.is_some() || production.is_none_or(|name| name == "_") {
            return Err(GoObservationError::InvalidResponse);
        }
        Self::check_test_functions(answer, &profiled, &functions)?;
        self.verify_declarations(&answer.test_declarations, &selected)?;
        self.verify_imports(&answer.test_imports, &selected)
    }

    fn verify_imports(
        &self,
        imports: &[TestImport],
        files: &BTreeMap<&str, PackageRole>,
    ) -> Result<(), GoObservationError> {
        let mut previous = ("", 0);
        for import in imports {
            let span = &import.span;
            if files.get(span.path.as_str()) != Some(&import.package_role)
                || !matches!(
                    import.package_role,
                    PackageRole::InternalTest | PackageRole::ExternalTest
                )
                || (span.path.as_str(), span.start_byte) <= previous
                || import.path.is_empty()
                || import.path.len() > 1024
            {
                return Err(GoObservationError::InvalidResponse);
            }
            let literal = self.base.span(span)?;
            if literal != format!("\"{}\"", import.path) && literal != format!("`{}`", import.path)
            {
                return Err(GoObservationError::InvalidResponse);
            }
            previous = (span.path.as_str(), span.start_byte);
        }
        Ok(())
    }

    fn verify_declarations(
        &self,
        declarations: &[TestDeclaration],
        files: &BTreeMap<&str, PackageRole>,
    ) -> Result<(), GoObservationError> {
        let mut previous = ("", 0);
        for row in declarations {
            let head = &row.signature_span;
            if !matches!(
                files.get(row.span.path.as_str()),
                Some(PackageRole::InternalTest | PackageRole::ExternalTest)
            ) || (head.path.as_str(), head.start_byte) < previous
                || !inside(&row.span, head)
                || self.base.span(&row.span)? != row.name
                || !self.base.span(head)?.starts_with("func")
                || !valid_test_name(&row.name)
                || row.kind == TestKind::TestMainHook && row.name != "TestMain"
            {
                return Err(GoObservationError::InvalidResponse);
            }
            previous = (head.path.as_str(), head.end_byte);
            match (&row.parameter, row.disposition) {
                (Some(parameter), TestDisposition::DirectStandardSignature) => {
                    self.verify_parameter(parameter, head, row.kind)?;
                }
                (None, status) if status != TestDisposition::DirectStandardSignature => {}
                _ => return Err(GoObservationError::InvalidResponse),
            }
        }
        Ok(())
    }

    fn verify_parameter(
        &self,
        parameter: &ParameterWitness,
        head: &Span,
        kind: TestKind,
    ) -> Result<(), GoObservationError> {
        let expected = match kind {
            TestKind::Test => "T",
            TestKind::TestMainHook => "M",
        };
        if !inside(&parameter.qualifier_span, head)
            || !inside(&parameter.type_name_span, head)
            || parameter.qualifier_span.end_byte >= parameter.type_name_span.start_byte
            || parameter.import_path_span.path != head.path
            || parameter.import_path_span.end_byte >= head.start_byte
            || self.base.span(&parameter.qualifier_span)? != parameter.qualifier
            || parameter.qualifier.is_empty()
            || parameter.qualifier == "_"
            || self.base.span(&parameter.type_name_span)? != expected
            || !matches!(
                self.base.span(&parameter.import_path_span)?,
                "\"testing\"" | "`testing`"
            )
        {
            return Err(GoObservationError::InvalidResponse);
        }
        Ok(())
    }
}

fn inside(span: &Span, outer: &Span) -> bool {
    span.path == outer.path
        && outer.start_byte <= span.start_byte
        && span.start_byte < span.end_byte
        && span.end_byte <= outer.end_byte
}

fn valid_test_name(name: &str) -> bool {
    // The pinned Go loader owns Unicode category matching. Reject known ASCII
    // mismatches here without substituting Rust's broader Unicode predicate.
    display_name(name)
        && name
            .strip_prefix("Test")
            .is_some_and(|rest| !rest.as_bytes().first().is_some_and(u8::is_ascii_lowercase))
}

fn valid_disposition(row: &TestFile) -> bool {
    if row
        .generated
        .is_some_and(|flag| !flag || row.disposition != Disposition::SelectedGoSource)
    {
        return false;
    }
    if row.disposition != Disposition::SelectedGoSource
        && (row.package_name.is_some() || row.package_role.is_some() || row.package_span.is_some())
    {
        return false;
    }
    match row.disposition {
        Disposition::ExcludedByNameOrConstraint => row.native_match == Some(false),
        Disposition::SelectedGoSource
        | Disposition::GoParseFailure
        | Disposition::GoAstLimit
        | Disposition::DualConstraintsUnsupported
        | Disposition::GeneratedSourceContextRequired
        | Disposition::CompilerDirectiveContextRequired => row.native_match == Some(true),
        Disposition::NativeSelectionError => row.native_match.is_some(),
        Disposition::VirtualSourceUnavailable => row.native_match.is_none(),
        _ => false,
    }
}

fn valid_package_diagnostic(status: TestStatus, code: Option<&str>) -> bool {
    matches!(
        (status, code),
        (
            TestStatus::InvalidSource,
            Some(
                "NATIVE_SELECTION_ERROR"
                    | "GO_PARSE_FAILURE"
                    | "CONFLICTING_PRODUCTION_PACKAGES"
                    | "CONFLICTING_TEST_ONLY_PACKAGES"
                    | "UNRECOGNIZED_TEST_PACKAGE"
            )
        ) | (
            TestStatus::Unsupported,
            Some(
                "CGO_CONTEXT_UNSUPPORTED"
                    | "DUAL_CONSTRAINTS_UNSUPPORTED"
                    | "GENERATED_SOURCE_CONTEXT_REQUIRED"
                    | "COMPILER_DIRECTIVE_CONTEXT_REQUIRED"
                    | "VIRTUAL_SOURCE_UNAVAILABLE"
                    | "PRODUCTION_PACKAGE_UNESTABLISHED"
            )
        ) | (
            TestStatus::ResourceLimit,
            Some("GO_TEST_DECLARATION_LIMIT" | "GO_AST_LIMIT")
        )
    )
}

#[cfg(test)]
pub(crate) fn test_selected_inventory(
    package: &str,
    selected: &[(&str, &str, &[u8], usize)],
) -> GoSelectedTestInventory {
    GoSelectedTestInventory {
        has_test_files: true,
        package_path: package.into(),
        source_binding: "sha256:test-source-binding".into(),
        native_list_digest: "sha256:test-native-list".into(),
        tests: selected
            .iter()
            .map(|(name, path, bytes, start)| GoSelectedTest {
                name: (*name).into(),
                path: (*path).into(),
                source_digest: sha256(bytes),
                signature_start_byte: *start,
            })
            .collect(),
        test_main_hook: None,
        imports: Vec::new(),
        profiles: Vec::new(),
        production_files: Vec::new(),
    }
}
