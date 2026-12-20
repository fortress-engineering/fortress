//! Explicit external materialization of one complete canonical static stack.
use fortress_core::audit::{
    compile_repository_projection_bundle, prepare_repository_certification_source,
};
use fortress_core::heavy_admission::DirectoryIdentity;
use fortress_core::observation::physical;
use fortress_core::portable::digest;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};

const USAGE: &str = "usage: fortress projections [path] [--go-command-host registration | --go-host registration [--go-test-host registration --go-tool path --go-tool-sha digest --go-scratch directory [--generated-source path generator output]...]] --output-dir new-external-directory [--format human|json]";
const MAX_OUTPUT_BYTES: usize = 2 * 1024 * 1024 * 1024;
const MAX_MEMBER_BYTES: usize = 512 * 1024 * 1024;
const MAX_STREAM_BYTES: usize = 1024 * 1024 * 1024;

fn projection_version(members: impl Iterator<Item = (impl AsRef<str>, usize)>) -> io::Result<u8> {
    let mut total = 0_usize;
    let mut version = 1;
    for (path, size) in members {
        if size == 0 || size > MAX_STREAM_BYTES {
            return Err(io::Error::other("RESOURCE_LIMIT: invalid projection size"));
        }
        if size > MAX_MEMBER_BYTES {
            if !fortress_core::control_layout::ControlLayout::standard()
                .is_external_projection(path.as_ref())
            {
                return Err(io::Error::other(
                    "RESOURCE_LIMIT: projection member exceeds 512 MiB",
                ));
            }
            version = 2;
        }
        total = total
            .checked_add(size)
            .filter(|n| *n <= MAX_OUTPUT_BYTES)
            .ok_or_else(|| io::Error::other("RESOURCE_LIMIT: projection output exceeds two GiB"))?;
    }
    Ok(version)
}

struct Options<'a> {
    generated: Vec<(&'a str, &'a str, &'a str)>,
    root: PathBuf,
    destination: PathBuf,
    human: bool,
    host: Option<PathBuf>,
    command_host: Option<PathBuf>,
    tests: Option<super::GoCertificationHost>,
}
fn parse(arguments: &[String]) -> Result<Options<'_>, String> {
    let mut generated = Vec::new();
    let mut host = None;
    let mut command_host = None;
    let (mut registration, mut tool, mut sha, mut scratch) = (None, None, None, None);
    let (mut root, mut destination, mut human) = (None, None, true);
    let mut arguments = arguments.iter();
    while let Some(value) = arguments.next() {
        match value.as_str() {
            "--generated-source" if generated.len() < 64 => {
                let mut next = || arguments.next().map(String::as_str).ok_or(USAGE);
                generated.push((next()?, next()?, next()?));
            }
            flag @ ("--go-host" | "--go-command-host")
                if host.is_none() && command_host.is_none() =>
            {
                let slot = if flag == "--go-host" {
                    &mut host
                } else {
                    &mut command_host
                };
                *slot = Some(PathBuf::from(
                    arguments
                        .next()
                        .filter(|v| !v.starts_with('-') && !v.is_empty())
                        .ok_or(USAGE)?,
                ));
            }
            flag @ ("--go-test-host" | "--go-tool" | "--go-tool-sha" | "--go-scratch") => {
                let value = arguments
                    .next()
                    .filter(|v| !v.is_empty() && !v.starts_with('-'))
                    .ok_or(USAGE)?;
                match flag {
                    "--go-test-host" if registration.is_none() => {
                        registration = Some(PathBuf::from(value));
                    }
                    "--go-tool" if tool.is_none() => tool = Some(PathBuf::from(value)),
                    "--go-tool-sha" if sha.is_none() => sha = Some(value.clone()),
                    "--go-scratch" if scratch.is_none() => scratch = Some(PathBuf::from(value)),
                    _ => return Err(USAGE.into()),
                }
            }
            "--output-dir" if destination.is_none() => {
                destination = Some(PathBuf::from(arguments.next().ok_or(USAGE)?));
            }
            "--format" => {
                human = match arguments.next().map(String::as_str) {
                    Some("human") => true,
                    Some("json") => false,
                    _ => return Err(USAGE.into()),
                }
            }
            value if !value.starts_with('-') && root.is_none() => root = Some(PathBuf::from(value)),
            _ => return Err(USAGE.into()),
        }
    }
    let tests =
        super::certification_host(registration, None, tool, sha, scratch).map_err(|()| USAGE)?;
    if (tests.is_some() && host.is_none()) || (!generated.is_empty() && tests.is_none()) {
        return Err(USAGE.into());
    }
    Ok(Options {
        generated,
        tests,
        root: root.unwrap_or_else(|| PathBuf::from(".")),
        destination: destination.ok_or(USAGE)?,
        human,
        command_host,
        host,
    })
}

pub(super) fn admit_destination(
    root: &Path,
    destination: &Path,
) -> io::Result<(PathBuf, DirectoryIdentity)> {
    if destination
        .components()
        .any(|part| matches!(part, Component::ParentDir))
    {
        return Err(io::Error::other("UNSAFE_PATH: parent traversal"));
    }
    let destination = std::path::absolute(destination)?;
    let parent = destination
        .parent()
        .ok_or_else(|| io::Error::other("UNSAFE_PATH: output parent missing"))?;
    let repository = DirectoryIdentity::capture(root)?;
    for ancestor in parent.ancestors() {
        let metadata = fs::symlink_metadata(ancestor)?;
        if repository.matches(ancestor)? {
            return Err(io::Error::other(
                "UNSAFE_PATH: output is physically inside source",
            ));
        }
        if physical::linked(&metadata) || !metadata.is_dir() {
            return Err(io::Error::other(
                "UNSAFE_PATH: output ancestor is not ordinary",
            ));
        }
    }
    let parent = parent.canonicalize()?;
    let destination = parent.join(
        destination
            .file_name()
            .ok_or_else(|| io::Error::other("UNSAFE_PATH: output name missing"))?,
    );
    if destination.starts_with(root.canonicalize()?) || fs::symlink_metadata(&destination).is_ok() {
        return Err(io::Error::other(
            "UNSAFE_PATH: output must be a new directory outside source",
        ));
    }
    Ok((destination, DirectoryIdentity::capture(&parent)?))
}

fn admit_measurements(
    phases: &[fortress_core::audit::EvaluationPhaseMeasurement],
) -> io::Result<()> {
    for phase in phases {
        for count in [
            Some(phase.wall_time_ns),
            phase.process_cpu_time_ms,
            phase
                .resident_bytes_before
                .map(|v| u64::try_from(v).unwrap_or(u64::MAX)),
            phase
                .resident_bytes_after
                .map(|v| u64::try_from(v).unwrap_or(u64::MAX)),
            phase
                .platform_virtual_bytes_before
                .map(|v| u64::try_from(v).unwrap_or(u64::MAX)),
            phase
                .platform_virtual_bytes_after
                .map(|v| u64::try_from(v).unwrap_or(u64::MAX)),
            Some(phase.collector_wall_time_ns),
        ] {
            if count.is_some_and(|value| value > 9_007_199_254_740_991) {
                return Err(io::Error::other(
                    "RESOURCE_LIMIT: diagnostic integer outside exact public range",
                ));
            }
        }
    }
    Ok(())
}

pub(super) fn static_workspace<T>(
    root: &Path,
    host: &Path,
    tests: &super::GoCertificationHost,
    produce: impl FnOnce(
        &Path,
        &fortress_core::audit::RepositoryGoCcgPreparation,
        &str,
        &[fortress_core::go_observation::GoSelectedTestInventory],
        fortress_core::audit::GoCertificationWorkspace<'_>,
        super::go_observation_command::WorkspaceLaunch,
        u16,
    ) -> Result<T, fortress_core::audit::AuditError>,
) -> Result<T, String> {
    let root = root.canonicalize().map_err(|e| e.to_string())?;
    let suite_host = super::go_native_suite::GoSuiteHost {
        project_root: &root,
        go_executable: &tests.tool,
        go_sha256: &tests.tool_sha,
        scratch_parent: &tests.scratch,
    };
    let declarations = super::go_native_suite::observe_authored_go_workspace_test_declarations(
        suite_host,
        &tests.registration,
    )?;
    let (prepared, inventories) = declarations.selected_test_preparation(&root)?;
    declarations
        .closure()
        .native()
        .check_test_bodies(suite_host)?;
    super::go_observation_command::collect_test_workspace(
        &root,
        host,
        tests,
        &inventories,
        |root, observed, workspace, launch, version| {
            produce(
                root,
                prepared.graph(),
                declarations.closure().native().toolchain(),
                observed,
                workspace,
                launch,
                version,
            )
        },
    )
}

fn capture_projections(
    root: &Path,
    host: Option<&Path>,
    tests: Option<&super::GoCertificationHost>,
    generated: &[fortress_core::audit::GeneratedArtifactInput<'_>],
) -> Result<fortress_core::audit::RepositoryProjectionBundle, String> {
    if let (Some(host), Some(tests)) = (host, tests) {
        static_workspace(
            root,
            host,
            tests,
            |root, ccg, toolchain, inventory, workspace, launch, version| {
                fortress_core::audit::compile_repository_go_projections_with_generated(
                    root, ccg, toolchain, inventory, workspace, launch, version, generated,
                )
            },
        )
    } else if let Some(host) = host {
        super::go_observation_command::collect_workspace_projection(
            root,
            host,
            fortress_core::audit::compile_projection_bundle_with_go_workspace_version,
        )
    } else {
        compile_repository_projection_bundle(root).map_err(|e| e.to_string())
    }
}

fn materialize(
    root: &Path,
    destination: &Path,
    command_host: Option<&Path>,
    host: Option<&Path>,
    tests: Option<&super::GoCertificationHost>,
    generated: &[fortress_core::audit::GeneratedArtifactInput<'_>],
) -> io::Result<Value> {
    let (destination, parent) = admit_destination(root, destination)?;
    // A Rust-only CCG cannot resolve selected Go Test references. Guard the
    // original physical workspace while static_workspace resolves both suites.
    if tests.is_some() {
        let source =
            fortress_core::audit::GoWorkspaceAuthoredSource::capture_for_test_discovery(root)
                .map_err(io::Error::other)?;
        let digest =
            fortress_core::certification::certification_source_digest(source.source_files());
        let bundle = capture_projections(root, host, tests, generated).map_err(io::Error::other)?;
        return publish(&destination, &parent, &bundle, || {
            source.revalidate().map_err(io::Error::other)?;
            Ok(digest == bundle.source_ref)
        });
    }
    let before = prepare_repository_certification_source(root).map_err(io::Error::other)?;
    let bundle = if let Some(path) = command_host {
        super::go_observation_command::SelectedCommandHost::read(root, path).and_then(|selected| {
            selected.run(root, |host, launch| {
                fortress_core::audit::go_commands::projections(root, host, launch)
            })
        })
    } else {
        capture_projections(root, host, tests, generated)
    }
    .map_err(io::Error::other)?;
    publish(&destination, &parent, &bundle, || {
        Ok(bundle.source_ref == before.digest
            && prepare_repository_certification_source(root).map_err(io::Error::other)? == before)
    })
}

fn publish(
    destination: &Path,
    parent: &DirectoryIdentity,
    bundle: &fortress_core::audit::RepositoryProjectionBundle,
    unchanged: impl Fn() -> io::Result<bool>,
) -> io::Result<Value> {
    if !unchanged()? {
        return Err(io::Error::other(
            "SOURCE_DRIFT: projection inputs changed during construction",
        ));
    }
    admit_measurements(&bundle.phase_measurements)?;
    let mut names = BTreeSet::new();
    let version = projection_version(
        bundle
            .projections
            .iter()
            .map(|(name, bytes)| (name, bytes.len())),
    )?;
    for logical in bundle.projections.keys() {
        let name = Path::new(logical)
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| io::Error::other("INVALID_PROJECTION_PATH"))?;
        if !names.insert(name) || name == "manifest.json" {
            return Err(io::Error::other("AMBIGUOUS_PROJECTION_PATH"));
        }
    }
    let parent_path = destination
        .parent()
        .ok_or_else(|| io::Error::other("UNSAFE_PATH"))?;
    if !parent.matches(parent_path)? {
        return Err(io::Error::other("SOURCE_DRIFT: output parent changed"));
    }
    fs::create_dir(destination)?;
    let owned = DirectoryIdentity::capture(destination)?;
    let mut files = Vec::new();
    let mut retained = Vec::new();
    for (logical, bytes) in &bundle.projections {
        if !parent.matches(parent_path)? || !owned.matches(destination)? {
            return Err(io::Error::other("SOURCE_DRIFT: output directory changed"));
        }
        let name = Path::new(logical)
            .file_name()
            .ok_or_else(|| io::Error::other("INVALID_PROJECTION_PATH"))?;
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(destination.join(name))?;
        output.write_all(bytes.as_bytes())?;
        output.sync_all()?;
        let metadata = output.metadata()?;
        physical::verify_regular(&destination.join(name), &output, &metadata)?;
        retained.push((destination.join(name), output, metadata));
        files.push(json!({"logical_path":logical,"file_name":name.to_str(),"bytes":bytes.len(),"digest":digest(bytes.as_bytes())}));
    }
    let result = json!({"$schema":format!("urn:fortress:diagnostic:v{version}:projection-materialization"),"schema_version":version,"claim":"STATIC_PROJECTIONS_ONLY","source_domain":"CERTIFICATION_SOURCE_IDENTITY","source_ref":bundle.source_ref,"execution":"NOT_RUN","certification":"NOT_ISSUED","authenticity":"UNVERIFIED","complete":true,"files":files,"phase_measurements":bundle.phase_measurements});
    if !parent.matches(parent_path)? || !owned.matches(destination)? {
        return Err(io::Error::other("SOURCE_DRIFT: output directory changed"));
    }
    for (path, handle, metadata) in &retained {
        physical::verify_regular(path, handle, metadata)?;
    }
    if !unchanged()? {
        return Err(io::Error::other(
            "SOURCE_DRIFT: projection inputs changed before completion",
        ));
    }
    // This completion marker is last. A partial directory is never a complete bundle.
    let mut marker = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(destination.join("manifest.json"))?;
    serde_json::to_writer_pretty(&mut marker, &result).map_err(io::Error::other)?;
    marker.write_all(b"\n")?;
    marker.sync_all()?;
    if !parent.matches(parent_path)? || !owned.matches(destination)? {
        return Err(io::Error::other("SOURCE_DRIFT: output directory changed"));
    }
    for (path, handle, metadata) in &retained {
        physical::verify_regular(path, handle, metadata)?;
    }
    Ok(result)
}

pub(super) fn run(
    arguments: &[String],
    output: &mut impl Write,
    error: &mut impl Write,
) -> io::Result<u8> {
    let Options {
        generated,
        root,
        destination,
        human,
        command_host,
        host,
        tests,
    } = match parse(arguments) {
        Ok(v) => v,
        Err(e) => {
            writeln!(error, "{e}")?;
            return Ok(super::EXIT_USAGE);
        }
    };
    let generated = match super::generated_inputs(&root, &generated) {
        Ok(records) => records,
        Err(message) => {
            writeln!(error, "{message}")?;
            return Ok(super::EXIT_USAGE);
        }
    };
    match materialize(
        &root,
        &destination,
        command_host.as_deref(),
        host.as_deref(),
        tests.as_ref(),
        &generated,
    ) {
        Ok(result) => {
            if human {
                writeln!(
                    output,
                    "{}",
                    fortress_core::query::render_inspection_value(&result)
                )?;
            } else {
                serde_json::to_writer_pretty(&mut *output, &result).map_err(io::Error::other)?;
                writeln!(output)?;
            }
            Ok(super::EXIT_SUCCESS)
        }
        Err(e) => {
            writeln!(
                error,
                "{}",
                json!({"error":{"code":"MATERIALIZATION_FAILED","message":e.to_string()}})
            )?;
            Ok(super::EXIT_USAGE)
        }
    }
}

/// `T-PROJECTION-STREAM-BOUNDS-001`
/// Fortress classification: infrastructure
#[test]
fn projection_storage_version_preserves_input_and_set_bounds() {
    let psm = "_info/program_semantic_model.json";
    let state = "_info/state_effect_analysis.json";
    let size = MAX_MEMBER_BYTES;
    let check = |path, bytes| projection_version(std::iter::once((path, bytes)));
    assert_eq!(check(psm, size).unwrap(), 1);
    assert_eq!(check(psm, size + 1).unwrap(), 2);
    assert!(check(psm, MAX_STREAM_BYTES + 1).is_err());
    assert!(check("_info/behavioral_flow_graph.json", size + 1).is_err());
    assert!(check("_info/unregistered.json", size + 1).is_err());
    assert!(check(psm, 0).is_err());
    let full = [(psm, MAX_STREAM_BYTES), (state, MAX_STREAM_BYTES)];
    assert_eq!(projection_version(full.into_iter()).unwrap(), 2);
    assert!(
        projection_version(
            full.into_iter()
                .chain([("_info/semantic_analysis.json", 1)])
        )
        .is_err()
    );
}
