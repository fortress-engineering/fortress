//! Admission of independently selected, compiler-verified named-file commands.

use super::{
    AuditError, GoCollectorPin, GoObservationError, NativeArtifactProjection,
    ObservedImplementation, PreparedAudit, SourceArchetypeObservation, SourceObservation,
    SourceOwnershipAuthority, SourceProfileFact, certification_source_digest,
};
use crate::implementation_observation::{
    Conditionality, ImplementationObservation, ObservationProvenance, SourceLocation,
};
use crate::portable::digest;
use crate::program_semantics::native_graph::{
    NativePointerObservations, NativePointerOperation, PointerOrigin,
};
use crate::source_architecture::{
    GO_COMMAND_PROFILE_ADAPTER, GO_SOURCE_PROFILE_ID, RegionCoverage, SemanticRegion,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

fn invalid(reason: &str) -> AuditError {
    AuditError::InputMismatch(format!("Go named command: {reason}").into())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Build {
    #[serde(rename = "$schema")]
    schema: String,
    schema_version: u16,
    subject: String,
    target: String,
    compiler: String,
    toolchain: String,
    sdk: String,
    tools_archive: String,
    environment: BTreeMap<String, String>,
    flags: Vec<String>,
    groups: BTreeMap<String, Group>,
}

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct Group {
    sources: Vec<Input>,
    binary_sha256: String,
    imports: Vec<String>,
    dependencies: BTreeMap<String, String>,
    #[serde(
        default,
        deserialize_with = "present_library",
        skip_serializing_if = "Option::is_none"
    )]
    library: Option<Library>,
}

fn present_library<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> Result<Option<Library>, D::Error> {
    Library::deserialize(input).map(Some)
}

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct Library {
    preparation: String,
    package_source_ref: String,
    generated_asset_ref: String,
    export_set_ref: String,
    export_count: usize,
    export_bytes: usize,
}

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct Input {
    path: String,
    sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Syntax {
    schema_version: u16,
    request_sha256: String,
    file: Input,
    sites: Vec<Site>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Site {
    kind: String,
    name: String,
    span: Span,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Span {
    path: String,
    start_byte: usize,
    end_byte: usize,
    start_line: u32,
    start_byte_column: u32,
}

fn hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|v| v.is_ascii_digit() || (b'a'..=b'f').contains(&v))
}

fn reference(s: &str) -> bool {
    s.strip_prefix("sha256:").is_some_and(hex)
}

/// Optional, separately authorized command analysis. Neither the project nor
/// the compiler receipt can select this analysis or establish its authenticity.
#[derive(Clone, Copy)]
pub struct DomainEvidence<'a> {
    /// Original report bytes.
    pub bytes: &'a [u8],
    /// Independent exact report digest.
    pub sha256: &'a str,
    /// Host-pinned unitchecker executable identity.
    pub analyzer_sha256: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Domains {
    #[serde(rename = "$schema")]
    schema: String,
    schema_version: u16,
    analyzer: String,
    build: String,
    groups: BTreeMap<String, DomainGroup>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DomainGroup {
    schema_version: u16,
    files: BTreeMap<String, String>,
    functions: usize,
    unlocated: usize,
    sites: Vec<PointerSite>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PointerSite {
    file: String,
    offset: usize,
    operation: String,
    pointer: String,
}

impl DomainEvidence<'_> {
    fn read(self, build: &Build, expected: &str) -> Result<Domains, AuditError> {
        if self.bytes.len() > 4 << 20
            || digest(self.bytes) != self.sha256
            || !reference(self.analyzer_sha256)
        {
            return Err(invalid("command domain digest"));
        }
        let report: Domains = crate::wire::parse_public_json(
            std::str::from_utf8(self.bytes).map_err(|_| invalid("domain encoding"))?,
        )
        .map_err(|_| invalid("domain wire"))?;
        if report.schema != "urn:fortress:evidence:v1:go-command-domains"
            || report.schema_version != 1
            || report.analyzer != self.analyzer_sha256
            || report.build != expected
            || !report.groups.keys().eq(build.groups.keys())
        {
            return Err(invalid("command domain context or population"));
        }
        for (name, group) in &report.groups {
            let recipe = &build.groups[name];
            let mut inputs = BTreeMap::new();
            for input in &recipe.sources {
                let filename = input.path.rsplit('/').next().unwrap_or_default();
                if filename.is_empty()
                    || inputs
                        .insert(filename.to_owned(), format!("sha256:{}", input.sha256))
                        .is_some()
                {
                    return Err(invalid("command domain input collision"));
                }
            }
            if let Some(lib) = &recipe.library
                && inputs
                    .insert("go_fs_assets.go".into(), lib.generated_asset_ref.clone())
                    .is_some()
            {
                return Err(invalid("generated command input collision"));
            }
            if group.schema_version != 1
                || !(1..=4096).contains(&group.functions)
                || group.unlocated.saturating_add(group.sites.len()) > 16384
                || group.files != inputs
            {
                return Err(invalid("command domain inputs or limits"));
            }
        }
        Ok(report)
    }
}

impl Domains {
    fn project(
        self,
        build: &Build,
        prepared: &PreparedAudit,
        binding: &str,
        evidence: &str,
    ) -> Result<NativePointerObservations, AuditError> {
        let mut result = NativePointerObservations {
            evidence: evidence.into(),
            binding: binding.into(),
            groups: self.groups.len(),
            unlocated: 0,
            generated: 0,
            operations: Vec::new(),
        };
        for (name, group) in self.groups {
            let recipe = &build.groups[&name];
            let mut files = BTreeMap::new();
            for input in &recipe.sources {
                let bytes = prepared
                    .observed_files
                    .get(&input.path)
                    .ok_or_else(|| invalid("unknown command source"))?;
                let text =
                    std::str::from_utf8(bytes).map_err(|_| invalid("command source encoding"))?;
                let starts = std::iter::once(0)
                    .chain(text.match_indices('\n').map(|(index, _)| index + 1))
                    .collect::<Vec<_>>();
                files.insert(
                    input.path.rsplit('/').next().unwrap_or_default(),
                    (&input.path, text, starts),
                );
            }
            result.unlocated += group.unlocated;
            for (ordinal, site) in group.sites.into_iter().enumerate() {
                if !matches!(site.operation.as_str(), "LOAD" | "STORE" | "FIELD_ADDRESS")
                    || site.offset >= 65536
                {
                    return Err(invalid("unknown pointer operation or position"));
                }
                let origin = match site.pointer.as_str() {
                    "ALLOCATED" => PointerOrigin::Allocation,
                    "NIL" => PointerOrigin::Nil,
                    "UNKNOWN" => PointerOrigin::Unknown,
                    _ => return Err(invalid("unsupported pointer origin")),
                };
                if site.file == "go_fs_assets.go" && recipe.library.is_some() {
                    if origin == PointerOrigin::Nil {
                        return Err(invalid("generated nil operand"));
                    }
                    result.generated += 1;
                    continue;
                }
                let Some((path, text, starts)) = files.get(site.file.as_str()) else {
                    return Err(invalid("unbound pointer site"));
                };
                if site.offset >= text.len() || !text.is_char_boundary(site.offset) {
                    return Err(invalid("invalid pointer offset"));
                }
                let line = starts.partition_point(|&start| start <= site.offset);
                result.operations.push(NativePointerOperation {
                    group: name.clone(),
                    ordinal,
                    path: (*path).clone(),
                    line: u32::try_from(line).map_err(|_| invalid("pointer line"))?,
                    column: u32::try_from(site.offset - starts[line - 1] + 1)
                        .map_err(|_| invalid("pointer column"))?,
                    operation: site.operation,
                    origin,
                });
            }
        }
        Ok(result)
    }
}

/// Host-selected build evidence and independently pinned analyzer.
pub struct CommandHost<'a> {
    /// Compiler output selected by the host, outside project authority.
    pub evidence: &'a [u8],
    /// Independently selected digest of the entire build record.
    pub evidence_sha256: &'a str,
    /// Exact compiler driver digest.
    pub compiler_sha256: &'a str,
    /// Exact selected SDK inventory.
    pub sdk_sha256: &'a str,
    /// Independent host selection of the full group inventory and dependency archive.
    pub inventory_sha256: &'a str,
    /// Independently selected SSA analysis, if available.
    pub domains: Option<DomainEvidence<'a>>,
    /// Bound analyzer and supervisor identities.
    pub pin: GoCollectorPin<'a>,
}

impl CommandHost<'_> {
    /// Checks the registered compiler evidence against the candidate before test execution.
    /// This preliminary check admits neither source observations nor execution evidence.
    ///
    /// # Errors
    /// Refuses mismatched source, host pins, compiler context or command inventory.
    pub fn preflight(&self, subject: &str) -> Result<(), AuditError> {
        if self.read_build()?.0.subject != subject {
            return Err(invalid("subject mismatch"));
        }
        Ok(())
    }

    fn read_build(&self) -> Result<(Build, Option<Domains>), AuditError> {
        let host = self;
        if host.evidence.len() > 1 << 20 || digest(host.evidence) != host.evidence_sha256 {
            return Err(invalid("compiler evidence digest"));
        }
        let build: Build = crate::wire::parse_public_json(
            std::str::from_utf8(host.evidence).map_err(|_| invalid("build encoding"))?,
        )
        .map_err(|_| invalid("build wire"))?;
        build.validate(host)?;
        // Multiple builds can cover exactly the same physical files.
        let inventory = serde_json::json!({
            "groups": build.groups,
            "tools_archive": build.tools_archive,
        });
        if digest(inventory.to_string().as_bytes()) != host.inventory_sha256 {
            return Err(invalid("command inventory mismatch"));
        }
        let domains = host
            .domains
            .map(|d| d.read(&build, host.evidence_sha256))
            .transpose()?;
        Ok((build, domains))
    }
}

impl Build {
    fn validate(&self, host: &CommandHost<'_>) -> Result<(), AuditError> {
        let os = std::env::consts::OS;
        let version = match (os, std::env::consts::ARCH) {
            ("windows", "x86_64") => "go1.22.12",
            ("linux", "x86_64") => "go1.22.2",
            _ => return Err(invalid("unsupported native platform")),
        };
        let environment = [
            ("CGO_ENABLED", "0"),
            ("GO111MODULE", "off"),
            ("GOAMD64", "v1"),
            ("GOARCH", "amd64"),
            ("GODEBUG", "gotypesalias=0"),
            ("GOENV", "off"),
            ("GOEXPERIMENT", ""),
            ("GOFLAGS", ""),
            ("GOMAXPROCS", "2"),
            ("GOPROXY", "off"),
            ("GOSUMDB", "off"),
            ("GOTOOLCHAIN", "local"),
            ("GOVCS", "*:off"),
            ("GOWORK", "off"),
            ("GOOS", os),
        ];
        if self.schema != "urn:fortress:evidence:v1:go-named-commands"
            || self.schema_version != 1
            || self.target != format!("{os}-x64")
            || self.toolchain != version
            || host.pin.go_toolchain != version
            || !reference(&self.subject)
            || !reference(host.pin.executable_sha256)
            || !reference(host.pin.supervisor_context_sha256)
            || !hex(&self.compiler)
            || !hex(&self.sdk)
            || !hex(&self.tools_archive)
            || host.compiler_sha256 != format!("sha256:{}", self.compiler)
            || host.sdk_sha256 != format!("sha256:{}", self.sdk)
            || self.flags != ["-trimpath", "-buildvcs=false", "-p=1", "-ldflags=-buildid="]
            || self.environment.len() != environment.len()
            || environment
                .iter()
                .any(|(k, v)| self.environment.get(*k).map(String::as_str) != Some(*v))
            || self.groups.is_empty()
            || self.groups.len() > 64
        {
            return Err(invalid("source, edition, environment or tool mismatch"));
        }
        Ok(())
    }
}

fn syntax(
    path: &str,
    bytes: &[u8],
    launch: &mut impl FnMut(&[u8]) -> Result<Vec<u8>, GoObservationError>,
) -> Result<Syntax, AuditError> {
    let source = digest(bytes);
    let req = serde_json::json!({"schema_version":1,"package_path":"command-line-arguments","go_version":"go1.22",
 "target_os":std::env::consts::OS,"target_arch":"amd64","files":[{"path":path,"sha256":source,"source_base64":STANDARD.encode(bytes)}]});
    let wire = serde_json::to_vec(&req).map_err(|_| invalid("command encoding"))?;
    let raw = launch(&wire).map_err(|e| invalid(&e.to_string()))?;
    if raw.len() > 1 << 20 {
        return Err(invalid("syntax byte limit"));
    }
    let output: Syntax = crate::wire::parse_public_json(
        std::str::from_utf8(&raw).map_err(|_| invalid("syntax encoding"))?,
    )
    .map_err(|_| invalid("syntax wire"))?;
    if output.schema_version != 1
        || output.request_sha256 != digest(&wire)
        || output.file.path != path
        || output.file.sha256 != source
        || output.sites.is_empty()
        || output.sites.len() > 4096
        || output.sites[0].kind != "PACKAGE_CLAUSE"
        || output.sites[0].name != "main"
    {
        return Err(invalid("syntax identity or population"));
    }
    let mut cursor = 0;
    let mut line = 1;
    let mut start = 0;
    for (index, site) in output.sites.iter().enumerate() {
        let loc = &site.span;
        if loc.path != path
            || loc.start_byte < cursor
            || loc.end_byte <= loc.start_byte
            || loc.end_byte > bytes.len()
            || site.name.is_empty()
            || site.name.len() > 1024
        {
            return Err(invalid("syntax span"));
        }
        for (i, byte) in bytes[cursor..loc.start_byte].iter().enumerate() {
            if *byte == b'\n' {
                line += 1;
                start = cursor + i + 1;
            }
        }
        let token = &bytes[loc.start_byte..loc.end_byte];
        let exact = match site.kind.as_str() {
            "IMPORT_DECLARATION" => {
                token
                    .strip_prefix(b"\"")
                    .and_then(|s| s.strip_suffix(b"\""))
                    == Some(site.name.as_bytes())
            }
            "PACKAGE_CLAUSE" => index == 0 && token == b"main",
            "FUNCTION" | "METHOD" | "TYPE" | "VARIABLE" | "CONSTANT" => {
                token == site.name.as_bytes()
            }
            _ => false,
        };
        if !exact
            || loc.start_line != line
            || loc.start_byte_column as usize != loc.start_byte - start + 1
        {
            return Err(invalid("syntax location or unsupported spelling"));
        }
        cursor = loc.end_byte;
    }
    Ok(output)
}
impl Group {
    fn verify(&self, files: &BTreeMap<String, Syntax>) -> Result<(), AuditError> {
        if !hex(&self.binary_sha256)
            || self.sources.is_empty()
            || self.sources.len() > 64
            || self.dependencies.len() > 256
            || self.dependencies.iter().any(|(name, origin)| {
                name.is_empty()
                    || name.len() > 240
                    || !matches!(origin.as_str(), "sdk" | "tools" | "mod")
            })
        {
            return Err(invalid("build inventory"));
        }
        let mut paths = BTreeSet::new();
        let mut imports = BTreeSet::new();
        let mut entries = 0;
        for input in &self.sources {
            let file = files
                .get(&input.path)
                .ok_or_else(|| invalid("unknown command input"))?;
            if !paths.insert(input.path.as_str())
                || file.file.sha256 != format!("sha256:{}", input.sha256)
            {
                return Err(invalid("conflicting command input"));
            }
            for site in &file.sites {
                if site.kind == "IMPORT_DECLARATION" {
                    imports.insert(site.name.as_str());
                }
                if site.kind == "FUNCTION" && site.name == "main" {
                    entries += 1;
                }
            }
        }
        if let Some(assets) = &self.library {
            if !matches!(
                assets.preparation.as_str(),
                "INSTALLED_STDLIB_GC_NO_CGO_V1" | "INSTALLED_STDLIB_GC_NO_CGO_PKGDEF_V2"
            ) || !reference(&assets.package_source_ref)
                || !reference(&assets.generated_asset_ref)
                || !reference(&assets.export_set_ref)
                || !(1..=160).contains(&assets.export_count)
                || !(1..=32 << 20).contains(&assets.export_bytes)
            {
                return Err(invalid("generated command inputs"));
            }
            imports.insert("embed");
        }
        if entries != 1
            || !imports
                .iter()
                .copied()
                .eq(self.imports.iter().map(String::as_str))
            || imports
                .iter()
                .any(|name| !self.dependencies.contains_key(*name))
        {
            return Err(invalid("import inventory or command entry"));
        }
        Ok(())
    }
}

fn project(
    path: &str,
    file: &Syntax,
    owner: &str,
    binding: &str,
    native: &mut NativeArtifactProjection,
    facts: &mut Vec<ImplementationObservation>,
) {
    let reference = format!("{binding}#/{path}");
    native
        .adapters_by_path
        .entry(path.into())
        .or_default()
        .insert(GO_COMMAND_PROFILE_ADAPTER.into());
    native.archetypes.push(SourceArchetypeObservation::new(
        path,
        GO_SOURCE_PROFILE_ID,
        ["GO_COMMAND_SOURCE"],
        GO_COMMAND_PROFILE_ADAPTER,
        &reference,
    ));
    for (index, site) in file.sites.iter().enumerate() {
        let evidence = format!("{reference}/sites/{index}");
        let line = site.span.start_line;
        let region = match site.kind.as_str() {
            "IMPORT_DECLARATION" => {
                let provenance = ObservationProvenance::new(
                    path,
                    owner,
                    &site.name,
                    SourceLocation::new(line, site.span.start_byte_column),
                    None,
                );
                facts.push(
                    ImplementationObservation::external(
                        owner,
                        path,
                        &site.name,
                        Conditionality::Unestablished,
                        provenance,
                    )
                    .with_language("go"),
                );
                SemanticRegion::Dependencies
            }
            "FUNCTION" | "METHOD" => SemanticRegion::Implementation,
            _ => SemanticRegion::Declarations,
        };
        native.observations.push(SourceObservation::new(
            path,
            region,
            RegionCoverage::Observed,
            GO_COMMAND_PROFILE_ADAPTER,
            &evidence,
            Some(line),
        ));
        native
            .facts
            .entry(path.into())
            .or_default()
            .push(SourceProfileFact::new(
                GO_SOURCE_PROFILE_ID,
                &site.kind,
                Some(site.name.clone()),
                None,
                RegionCoverage::Observed,
                evidence,
                Some(line),
            ));
    }
}

fn admit(
    prepared: &PreparedAudit,
    build: &Build,
    host: &CommandHost<'_>,
    mut launch: impl FnMut(&[u8]) -> Result<Vec<u8>, GoObservationError>,
) -> Result<(NativeArtifactProjection, ObservedImplementation), AuditError> {
    if build.subject != certification_source_digest(&prepared.observed_files)
        || !crate::standard::admits_command_observations(prepared.standard.bundle.edition())
    {
        return Err(invalid("subject or edition mismatch"));
    }
    let mut files = BTreeMap::new();
    let mut owners = BTreeMap::new();
    let mut count = 0;
    for (path, bytes) in prepared
        .observed_files
        .iter()
        .filter(|(p, _)| p.strip_suffix(".go").is_some())
    {
        if files.len() >= 64 || bytes.len() > 65536 || path.ends_with("_test.go") {
            return Err(invalid("command source scope"));
        }
        let mut selected = prepared
            .native_source_ownerships
            .iter()
            .filter(|s| s.source_path() == path);
        let Some(owner) = selected.next() else {
            return Err(invalid("missing source owner"));
        };
        if selected.next().is_some()
            || owner.authority() != SourceOwnershipAuthority::DeclaredModule
        {
            return Err(invalid("ambiguous source owner"));
        }
        owners.insert(path.clone(), owner.owner());
        let file = syntax(path, bytes, &mut launch)?;
        count += file.sites.len();
        if count > 32768 {
            return Err(invalid("command population limit"));
        }
        files.insert(path.clone(), file);
    }
    let mut selected = BTreeSet::new();
    let mut origins = BTreeMap::new();
    for (group, command) in &build.groups {
        command.verify(&files)?;
        let mut owner = None;
        for input in &command.sources {
            let current = owners[&input.path];
            if owner.replace(current).is_some_and(|o| o != current) {
                return Err(invalid(
                    "cross-Module command composition requires explicit evidence",
                ));
            }
            selected.insert(input.path.as_str());
        }
        if group.is_empty()
            || command.dependencies.iter().any(|(name, origin)| {
                origins
                    .insert(name, origin)
                    .is_some_and(|old| old != origin)
            })
        {
            return Err(invalid("conflicting dependency origins"));
        }
    }
    if selected.len() != files.len() {
        return Err(invalid("incomplete source selection"));
    }
    let mut native = NativeArtifactProjection::default();
    let mut facts = Vec::new();
    let binding = digest(
        format!(
            "go-named-command-v1\n{}\n{}\n{}\n{}",
            host.evidence_sha256,
            host.pin.executable_sha256,
            host.pin.supervisor_context_sha256,
            prepared.standard.bundle.digest()
        )
        .as_bytes(),
    );
    let binding = host.domains.map_or(binding.clone(), |d| {
        digest(
            format!(
                "go-command-domains-v1\n{binding}\n{}\n{}",
                d.analyzer_sha256, d.sha256
            )
            .as_bytes(),
        )
    });
    for (path, file) in &files {
        project(path, file, owners[path], &binding, &mut native, &mut facts);
    }
    native.command_binding = Some(binding);
    Ok((
        native,
        ObservedImplementation::from_facts(
            prepared.snapshot.snapshot_fingerprint(),
            "fortress-go-command",
            "1.0.0",
            facts,
            Vec::new(),
        ),
    ))
}

/// Prepares the complete Rust inventory and a read-only test fixture. The fixture
/// contains no executable paths, permissions, test verdicts or certification results.
///
/// # Errors
/// Refuses source drift, inconsistent compiler evidence and invalid analyzer replies.
pub fn prepare_rust_suite(
    root: &std::path::Path,
    host: &CommandHost<'_>,
    mut launch: impl FnMut(&[u8]) -> Result<Vec<u8>, GoObservationError>,
) -> Result<
    (
        super::CertificationSourceIdentity,
        Vec<crate::rust_test_analyzer::RustTestFact>,
        Vec<u8>,
    ),
    AuditError,
> {
    let source =
        super::NativeSource::capture(root, "Go").map_err(super::go_execution_source_error)?;
    let prepared = super::prepare_audit(root)?;
    let mut replies = BTreeMap::new();
    command_inputs(&source, &prepared, host, |request| {
        let reply = launch(request)?;
        if reply.len() > 1 << 20
            || replies
                .insert(digest(request), STANDARD.encode(&reply))
                .is_some()
        {
            return Err(GoObservationError::UnsupportedContext);
        }
        Ok(reply)
    })?;
    source
        .revalidate()
        .map_err(super::go_execution_source_error)?;
    let fixture = serde_json::json!({
        "version": 1,
        "evidence": STANDARD.encode(host.evidence),
        "evidence_sha256": host.evidence_sha256,
        "compiler": host.compiler_sha256,
        "sdk": host.sdk_sha256,
        "inventory": host.inventory_sha256,
        "analyzer": host.pin.executable_sha256,
        "context": host.pin.supervisor_context_sha256,
        "toolchain": host.pin.go_toolchain,
        "domains": host.domains.map(|d| (STANDARD.encode(d.bytes), d.sha256, d.analyzer_sha256)),
        "replies": replies,
    });
    let bytes = serde_json::to_vec(&fixture).map_err(|_| invalid("test fixture serialization"))?;
    let (identity, tests) = super::prepared_rust_test_inventory(prepared);
    Ok((identity, tests, bytes))
}

fn stack(
    root: &std::path::Path,
    host: &CommandHost<'_>,
    launch: impl FnMut(&[u8]) -> Result<Vec<u8>, GoObservationError>,
    measurements: &mut super::EvaluationPhaseRecorder,
) -> Result<super::CertificationSemanticStack, AuditError> {
    let source =
        super::NativeSource::capture(root, "Go").map_err(super::go_execution_source_error)?;
    let prepared = super::prepare_audit(root)?;
    let (native, observed) = command_inputs(&source, &prepared, host, launch)?;
    measurements.record("command_observation");
    let result = super::compile_transient_certification_stack_selected(
        prepared,
        measurements,
        Some(&observed),
        None,
        &native,
    )?;
    source
        .revalidate()
        .map_err(super::go_execution_source_error)?;
    Ok(result)
}

fn command_inputs(
    source: &super::NativeSource<'_>,
    prepared: &PreparedAudit,
    host: &CommandHost<'_>,
    launch: impl FnMut(&[u8]) -> Result<Vec<u8>, GoObservationError>,
) -> Result<(NativeArtifactProjection, ObservedImplementation), AuditError> {
    let (build, domains) = host.read_build()?;
    if prepared.observed_files.digest() != source.view.digest() {
        return Err(invalid("source changed before analysis"));
    }
    let (mut native, observed) = admit(prepared, &build, host, launch)?;
    if let (Some(report), Some(evidence)) = (domains, host.domains) {
        native.command_domains = Some(
            report.project(
                &build,
                prepared,
                native
                    .command_binding
                    .as_deref()
                    .ok_or_else(|| invalid("missing command binding"))?,
                evidence.sha256,
            )?,
        );
    }
    Ok((native, observed))
}

/// Audits explicit compiler observations without running any native test suite.
///
/// # Errors
/// Refuses a mismatched compiler, source, analyzer, authority or build inventory.
pub fn audit(
    root: &std::path::Path,
    host: &CommandHost<'_>,
    launch: impl FnMut(&[u8]) -> Result<Vec<u8>, GoObservationError>,
) -> Result<super::AuditResult, AuditError> {
    Ok(stack(
        root,
        host,
        launch,
        &mut super::EvaluationPhaseRecorder::new(),
    )?
    .audit)
}

/// Rebuilds static projections using the same admission and stack as certification.
///
/// # Errors
/// Rejects inconsistent command evidence or an incomplete projection bundle.
pub fn projections(
    root: &std::path::Path,
    host: &CommandHost<'_>,
    launch: impl FnMut(&[u8]) -> Result<Vec<u8>, GoObservationError>,
) -> Result<super::RepositoryProjectionBundle, AuditError> {
    let mut measurements = super::EvaluationPhaseRecorder::new();
    let stack = stack(root, host, launch, &mut measurements)?;
    super::projection_bundle(&stack, measurements)
}

/// Admits independent command observations alongside the mandatory Rust suite.
///
/// # Errors
/// Refuses invalid analysis evidence or any ordinary certification error.
pub fn certify(
    root: &std::path::Path,
    host: &CommandHost<'_>,
    launch: impl FnMut(&[u8]) -> Result<Vec<u8>, GoObservationError>,
    suite: super::RustSuiteExecution,
    selection: Option<super::ProviderSelection<'_>>,
) -> Result<super::RepositoryCertificationBundle, AuditError> {
    let mut measurements = super::EvaluationPhaseRecorder::new();
    let stack = stack(root, host, launch, &mut measurements)?;
    let mut result =
        super::certification_bundle_from_stack(&stack, suite, selection.map(|s| (root, s)))?;
    measurements.record("certification_products_and_serialization");
    result.phase_measurements = measurements.finish();
    Ok(result)
}
