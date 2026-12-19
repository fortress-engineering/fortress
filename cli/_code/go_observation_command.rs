//! Explicit, read-only host admission for bounded Go compiler observations.

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use fortress_core::audit::NativeProgramCapture;
use fortress_core::go_observation::{
    GoBuildContext, GoCallableHost, GoCallableSelection, GoCollectorPin, GoModuleSelection,
    GoNativeTestObservation, GoNativeWorkspaceObservation, GoObservationError, GoPackageSelection,
    GoTypeComparison, GoTypeSelector, GoWorkspaceMember, GoWorkspaceSelection,
    observe_go_authored_call_return, observe_go_authored_native_return,
    observe_go_authored_workspace_native_tests, observe_go_module_dependencies,
    observe_go_module_dependency_intent, observe_go_native, observe_go_native_build,
    observe_go_native_module, observe_go_native_tests, observe_go_native_workspace,
    observe_go_native_workspace_v5, observe_go_native_workspace_v6, observe_go_native_workspace_v7,
    observe_go_native_workspace_v8, observe_go_workspace_dependencies,
    observe_go_workspace_native_tests,
};
use fortress_core::native_regions::NativeRegionInput;
use fortress_core::observation::is_canonical_relative_path;
use fortress_core::portable::{canonical, digest};
use fortress_core::wire::{JsonAdmissionLimits, admit_json, parse_public_json, readable_text};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::NativeSourceProjection;

const SCHEMA: &str = "urn:fortress:host:v1:go-collector-registration";
const MODULE_SCHEMA: &str = "urn:fortress:host:v3:go-module-collector-registration";
const WORKSPACE_SCHEMA: &str = "urn:fortress:host:v4:go-workspace-collector-registration";
const WORKSPACE_V5_SCHEMA: &str = "urn:fortress:host:v5:go-workspace-collector-registration";
const WORKSPACE_V6_SCHEMA: &str = "urn:fortress:host:v6:go-workspace-collector-registration";
const WORKSPACE_V7_SCHEMA: &str = "urn:fortress:host:v7:go-workspace-collector-registration";
const WORKSPACE_V8_SCHEMA: &str = "urn:fortress:host:v8:go-workspace-collector-registration";
const WORKSPACE_V9_SCHEMA: &str = "urn:fortress:host:v9:go-workspace-collector-registration";
const BUILD_SCHEMA: &str = "urn:fortress:host:v2:go-build-collector-registration";
const TEST_SCHEMA: &str = "urn:fortress:host:v1:go-test-registration";
const REGISTRATION_LIMIT: usize = 16 * 1024;
const TIMEOUT: Duration = Duration::from_secs(5);
const ENVIRONMENT: [(&str, &str); 3] = [
    ("GOMAXPROCS", "2"),
    ("GODEBUG", "gotypesalias=0"),
    ("GOMEMLIMIT", "128MiB"),
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Registration {
    #[serde(rename = "$schema")]
    schema: String,
    schema_version: u16,
    executable: PathBuf,
    executable_sha256: String,
    toolchain: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BuildRegistration {
    #[serde(rename = "$schema")]
    schema: String,
    schema_version: u16,
    executable: PathBuf,
    executable_sha256: String,
    toolchain: String,
    build_context: GoBuildContext,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Legacy,
    Build,
    Module,
    Workspace,
    WorkspaceV5,
    WorkspaceV6,
    WorkspaceV7,
    WorkspaceV8,
    WorkspaceV9,
    Tests,
}

impl Mode {
    fn workspace_version(self) -> Result<u16, &'static str> {
        Ok(match self {
            Self::Workspace => 4,
            Self::WorkspaceV5 => 5,
            Self::WorkspaceV6 => 6,
            Self::WorkspaceV7 => 7,
            Self::WorkspaceV8 => 8,
            Self::WorkspaceV9 => 9,
            _ => return Err("workspace operation requires workspace registration"),
        })
    }
    fn cli_usage(self) -> &'static str {
        match self {
            Self::Legacy => {
                "--observe-go project host-registration directory package-path go-version target-os target-arch [--source-regions source-path | --source-model source-path]"
            }
            Self::Build => {
                "--observe-go-build project host-registration directory package-path go-version target-os target-arch"
            }
            Self::Tests => {
                "--observe-go-tests project host-registration directory package-path go-version target-os target-arch"
            }
            Self::Module => {
                "--observe-go-module project host-registration module-directory module-path entry-path target-os target-arch [--source-regions source-path | --source-model source-path | --dependencies | --dependency-intent | --authored-return function body-registration | --authored-call-return function body-registration | left-package left-type right-package right-type]"
            }
            Self::Workspace => {
                "--observe-go-workspace project host-registration go.work entry-package target-os target-arch [--source-regions source-path | --source-model source-path | --dependencies]"
            }
            Self::WorkspaceV5 => {
                "--observe-go-workspace-v5 project host-registration go.work entry-package target-os target-arch [--source-regions source-path | --source-model source-path]"
            }
            Self::WorkspaceV6 => {
                "--observe-go-workspace-v6 project host-registration go.work entry-package target-os target-arch [--source-regions source-path | --source-model source-path]"
            }
            Self::WorkspaceV7 => {
                "--observe-go-workspace-v7 project host-registration go.work entry-package target-os target-arch [--source-regions source-path | --source-model source-path]"
            }
            Self::WorkspaceV9 => {
                "--compile-go-workspace-v9 project host-registration go.work entry-package target-os target-arch"
            }
            Self::WorkspaceV8 => {
                "--observe-go-workspace-v8 project host-registration go.work entry-package target-os target-arch [--source-regions source-path | --source-model source-path]"
            }
        }
    }

    fn format(self) -> &'static str {
        match self {
            Self::Legacy => "pinned-go-collector-host-v1",
            Self::Build => "pinned-go-build-collector-host-v2",
            Self::Tests => "pinned-go-test-declaration-host-v1",
            Self::Module => "pinned-go-module-collector-host-v3",
            Self::Workspace => "pinned-go-workspace-collector-host-v4",
            Self::WorkspaceV5 => "pinned-go-workspace-collector-host-v5",
            Self::WorkspaceV6 => "pinned-go-workspace-collector-host-v6",
            Self::WorkspaceV7 => "pinned-go-workspace-collector-host-v7",
            Self::WorkspaceV8 => "pinned-go-workspace-collector-host-v8",
            Self::WorkspaceV9 => "pinned-go-workspace-collector-host-v9",
        }
    }
}

pub(super) fn run<O: Write, E: Write>(
    arguments: &[String],
    output: &mut O,
    error: &mut E,
) -> io::Result<u8> {
    run_mode(arguments, output, error, Mode::Legacy)
}

pub(super) fn run_build<O: Write, E: Write>(
    arguments: &[String],
    output: &mut O,
    error: &mut E,
) -> io::Result<u8> {
    run_mode(arguments, output, error, Mode::Build)
}

pub(super) fn run_module<O: Write, E: Write>(
    arguments: &[String],
    output: &mut O,
    error: &mut E,
) -> io::Result<u8> {
    run_mode(arguments, output, error, Mode::Module)
}

pub(super) fn run_tests<O: Write, E: Write>(
    arguments: &[String],
    output: &mut O,
    error: &mut E,
) -> io::Result<u8> {
    run_mode(arguments, output, error, Mode::Tests)
}

pub(super) fn run_workspace<O: Write, E: Write>(
    arguments: &[String],
    output: &mut O,
    error: &mut E,
) -> io::Result<u8> {
    run_workspace_mode(arguments, output, error, Mode::Workspace)
}

pub(super) fn run_workspace_v5<O: Write, E: Write>(
    arguments: &[String],
    output: &mut O,
    error: &mut E,
) -> io::Result<u8> {
    run_workspace_mode(arguments, output, error, Mode::WorkspaceV5)
}

pub(super) fn run_workspace_v6<O: Write, E: Write>(
    arguments: &[String],
    output: &mut O,
    error: &mut E,
) -> io::Result<u8> {
    run_workspace_mode(arguments, output, error, Mode::WorkspaceV6)
}

pub(super) fn run_workspace_v7<O: Write, E: Write>(
    arguments: &[String],
    output: &mut O,
    error: &mut E,
) -> io::Result<u8> {
    run_workspace_mode(arguments, output, error, Mode::WorkspaceV7)
}

pub(super) fn run_workspace_v8<O: Write, E: Write>(
    arguments: &[String],
    output: &mut O,
    error: &mut E,
) -> io::Result<u8> {
    run_workspace_mode(arguments, output, error, Mode::WorkspaceV8)
}

fn run_workspace_mode<O: Write, E: Write>(
    arguments: &[String],
    output: &mut O,
    error: &mut E,
    mode: Mode,
) -> io::Result<u8> {
    match collect_workspace(arguments, mode) {
        Ok(bytes) => {
            super::write_projection(None, output, &bytes)?;
            Ok(super::EXIT_SUCCESS)
        }
        Err(failure) => {
            writeln!(
                error,
                "Go workspace observation failed: {}\nusage: fortress psm {}",
                readable_text(&failure),
                mode.cli_usage()
            )?;
            Ok(super::EXIT_USAGE)
        }
    }
}

/// Compiles the ordinary v7 PSM with one pinned Go v5 workspace host.
pub(super) fn run_workspace_model_v5<O: Write, E: Write>(
    arguments: &[String],
    output: &mut O,
    error: &mut E,
) -> io::Result<u8> {
    run_workspace_model_version(arguments, output, error, Mode::WorkspaceV5)
}

pub(super) fn run_workspace_model_v6<O: Write, E: Write>(
    arguments: &[String],
    output: &mut O,
    error: &mut E,
) -> io::Result<u8> {
    run_workspace_model_version(arguments, output, error, Mode::WorkspaceV6)
}

pub(super) fn run_workspace_model_v7<O: Write, E: Write>(
    arguments: &[String],
    output: &mut O,
    error: &mut E,
) -> io::Result<u8> {
    run_workspace_model_version(arguments, output, error, Mode::WorkspaceV7)
}

/// Compiles the ordinary v10 PSM with one pinned Go v8 workspace host.
pub(super) fn run_workspace_model_v8<O: Write, E: Write>(
    arguments: &[String],
    output: &mut O,
    error: &mut E,
) -> io::Result<u8> {
    run_workspace_model_version(arguments, output, error, Mode::WorkspaceV8)
}

/// Compiles the ordinary v10 PSM with one pinned Go v9 workspace host.
pub(super) fn run_workspace_model_v9<O: Write, E: Write>(
    arguments: &[String],
    output: &mut O,
    error: &mut E,
) -> io::Result<u8> {
    run_workspace_model_version(arguments, output, error, Mode::WorkspaceV9)
}

fn run_workspace_model_version<O: Write, E: Write>(
    arguments: &[String],
    output: &mut O,
    error: &mut E,
    mode: Mode,
) -> io::Result<u8> {
    match collect_workspace_model_version(arguments, mode) {
        Ok(bytes) => {
            super::write_projection(None, output, &bytes)?;
            Ok(super::EXIT_SUCCESS)
        }
        Err(failure) => {
            writeln!(
                error,
                "Go PSM compilation failed: {}\nusage: fortress psm --compile-go-workspace-v{} project host-registration go.work entry-package target-os target-arch",
                readable_text(&failure),
                mode.workspace_version().map_err(io::Error::other)?,
            )?;
            Ok(super::EXIT_USAGE)
        }
    }
}

fn collect_workspace_model_version(arguments: &[String], mode: Mode) -> Result<Vec<u8>, String> {
    let [root, registration, workspace, entry, target_os, target_arch] = arguments else {
        return Err("An exact workspace and trusted host registration are required.".into());
    };
    if workspace != "go.work" {
        return Err("The selected workspace must be the project root go.work.".into());
    }
    let root = Path::new(root)
        .canonicalize()
        .map_err(|error| error.to_string())?;
    let members = selected_workspace_members(&root)?;
    let selected = members
        .iter()
        .map(|(directory, module_path)| GoWorkspaceMember {
            directory,
            module_path,
        })
        .collect::<Vec<_>>();
    with_registered_collector(
        &root,
        Path::new(registration),
        mode,
        |context, pin, command| {
            let context = context.ok_or("UNSUPPORTED_COLLECTOR_REGISTRATION_VERSION")?;
            let selection = GoWorkspaceSelection {
                workspace_path: workspace,
                members: &selected,
                entry_path: entry,
                target_os,
                target_arch,
                comparison: None,
            };
            let model = fortress_core::audit::compile_repository_psm_with_go_workspace_version(
                &root,
                selection,
                context,
                pin,
                |bytes| run_collector(command, bytes, pin.executable_sha256),
                mode.workspace_version()?,
            )
            .map_err(|error| error.to_string())?;
            encode_observation(model)
        },
    )
}

pub(super) fn run_workspace_audit<O: Write, E: Write>(
    arguments: &[String],
    output: &mut O,
    error: &mut E,
) -> io::Result<u8> {
    run_workspace_audit_mode(arguments, output, error, Mode::Workspace)
}

pub(super) fn run_workspace_audit_v5<O: Write, E: Write>(
    arguments: &[String],
    output: &mut O,
    error: &mut E,
) -> io::Result<u8> {
    run_workspace_audit_mode(arguments, output, error, Mode::WorkspaceV5)
}

pub(super) fn run_workspace_audit_v6<O: Write, E: Write>(
    arguments: &[String],
    output: &mut O,
    error: &mut E,
) -> io::Result<u8> {
    run_workspace_audit_mode(arguments, output, error, Mode::WorkspaceV6)
}

pub(super) fn run_workspace_audit_v7<O: Write, E: Write>(
    arguments: &[String],
    output: &mut O,
    error: &mut E,
) -> io::Result<u8> {
    run_workspace_audit_mode(arguments, output, error, Mode::WorkspaceV7)
}

/// Selects a supported pinned workspace protocol from a bounded registration.
///
/// The collector is still fully verified by `with_registered_collector` before
/// any native process is launched.
pub(super) fn workspace_host_mode(registration: &Path) -> Result<u16, String> {
    let bytes = super::provider_command::read_bounded(registration, REGISTRATION_LIMIT)?;
    let text = std::str::from_utf8(&bytes).map_err(|error| error.to_string())?;
    let declared: BuildRegistration = parse_public_json(text).map_err(|error| error.to_string())?;
    match (declared.schema.as_str(), declared.schema_version) {
        (WORKSPACE_V7_SCHEMA, 7) => Ok(7),
        (WORKSPACE_V8_SCHEMA, 8) => Ok(8),
        (WORKSPACE_V9_SCHEMA, 9) => Ok(9),
        _ => Err("UNSUPPORTED_COLLECTOR_REGISTRATION_VERSION".into()),
    }
}

pub(super) fn run_workspace_audit_v8<O: Write, E: Write>(
    arguments: &[String],
    output: &mut O,
    error: &mut E,
) -> io::Result<u8> {
    run_workspace_audit_mode(arguments, output, error, Mode::WorkspaceV8)
}

/// Captures one exact affected snapshot using a pinned Go workspace host.
pub(super) fn collect_workspace_affected_snapshot(
    root: &Path,
    registration: &Path,
    version: u16,
) -> Result<fortress_core::affected_analysis::AffectedSnapshot, String> {
    let mode = match version {
        7 => Mode::WorkspaceV7,
        8 => Mode::WorkspaceV8,
        9 => Mode::WorkspaceV9,
        _ => return Err("UNSUPPORTED_COLLECTOR_REGISTRATION_VERSION".into()),
    };
    with_workspace_selection(
        root,
        registration,
        mode,
        |root, selection, context, pin, command| {
            fortress_core::audit::compile_repository_affected_snapshot_with_go_workspace_version(
                root,
                selection,
                context,
                pin,
                |bytes| run_collector(command, bytes, pin.executable_sha256),
                version,
            )
            .map_err(|error| error.to_string())
        },
    )
}

/// Captures selected Go findings and comparison state through the shared lifecycle stack.
pub(super) fn collect_workspace_finding_adoption(
    root: &Path,
    registration: &Path,
) -> Result<fortress_core::audit::FindingCapture, String> {
    let mode = complete_workspace_mode(registration)?;
    with_workspace_selection(
        root,
        registration,
        mode,
        |root, selection, context, pin, command| {
            fortress_core::audit::capture_finding_adoption_with_go_workspace_version(
                root,
                selection,
                context,
                pin,
                |bytes| run_collector(command, bytes, pin.executable_sha256),
                mode.workspace_version()?,
            )
            .map_err(|error| error.to_string())
        },
    )
}

pub(super) type WorkspaceLaunch = Box<dyn FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>>;

pub(super) fn collect_workspace_projection<T>(
    root: &Path,
    registration: &Path,
    project: impl FnOnce(
        &Path,
        GoWorkspaceSelection<'_>,
        GoBuildContext,
        &GoCollectorPin<'_>,
        WorkspaceLaunch,
        u16,
    ) -> Result<T, fortress_core::audit::AuditError>,
) -> Result<T, String> {
    let mode = complete_workspace_mode(registration)?;
    with_workspace_selection(
        root,
        registration,
        mode,
        |root, selection, context, pin, command| {
            let executable = pin.executable_sha256.to_owned();
            project(
                root,
                selection,
                context,
                pin,
                Box::new(move |bytes| run_collector(command, bytes, &executable)),
                mode.workspace_version()?,
            )
            .map_err(|error| error.to_string())
        },
    )
}

fn with_workspace_selection<T>(
    root: &Path,
    registration: &Path,
    mode: Mode,
    project: impl FnOnce(
        &Path,
        GoWorkspaceSelection<'_>,
        GoBuildContext,
        &GoCollectorPin<'_>,
        Command,
    ) -> Result<T, String>,
) -> Result<T, String> {
    let root = root.canonicalize().map_err(|error| error.to_string())?;
    let members = selected_workspace_members(&root)?;
    with_selected_members(&root, registration, mode, &members, project)
}

fn with_selected_members<T>(
    root: &Path,
    registration: &Path,
    mode: Mode,
    members: &[(String, String)],
    project: impl FnOnce(
        &Path,
        GoWorkspaceSelection<'_>,
        GoBuildContext,
        &GoCollectorPin<'_>,
        Command,
    ) -> Result<T, String>,
) -> Result<T, String> {
    let entry = members
        .iter()
        .map(|(_, module_path)| module_path.as_str())
        .min()
        .ok_or("No supported root go.work members")?;
    let selected_members = members
        .iter()
        .map(|(directory, module_path)| GoWorkspaceMember {
            directory,
            module_path,
        })
        .collect::<Vec<_>>();
    let target_arch = if std::env::consts::ARCH == "x86_64" {
        "amd64"
    } else {
        "unsupported"
    };
    with_registered_collector(root, registration, mode, |context, pin, command| {
        let context = context.ok_or("UNSUPPORTED_COLLECTOR_REGISTRATION_VERSION")?;
        let selection = GoWorkspaceSelection {
            workspace_path: "go.work",
            members: &selected_members,
            entry_path: entry,
            target_os: std::env::consts::OS,
            target_arch,
            comparison: None,
        };
        project(root, selection, context, pin, command)
    })
}

fn complete_workspace_mode(registration: &Path) -> Result<Mode, String> {
    match workspace_host_mode(registration)? {
        8 => Ok(Mode::WorkspaceV8),
        9 => Ok(Mode::WorkspaceV9),
        _ => Err("COMPLETE_GO_WORKSPACE_REGISTRATION_REQUIRED".into()),
    }
}

type TestInventory = fortress_core::go_observation::GoSelectedTestInventory;

pub(super) fn collect_test_workspace<T>(
    root: &Path,
    registration: &Path,
    host: &super::GoCertificationHost,
    inventories: &[TestInventory],
    project: impl FnOnce(
        &Path,
        &[TestInventory],
        fortress_core::audit::GoCertificationWorkspace<'_>,
        WorkspaceLaunch,
        u16,
    ) -> Result<T, fortress_core::audit::AuditError>,
) -> Result<T, String> {
    let source = fortress_core::audit::GoWorkspaceAuthoredSource::capture_for_test_discovery(root)
        .map_err(|error| error.to_string())?;
    let mode = complete_workspace_mode(registration)?;
    let version = mode.workspace_version()?;
    let members = workspace_members(&source);
    let bundle = with_selected_members(
        root,
        registration,
        mode,
        &members,
        |root, selected, build_context, pin, command| {
            let observed;
            let tests = if version == 9 && !inventories.is_empty() {
                observed = super::go_native_suite::observe_test_bodies(
                    super::go_native_suite::GoSuiteHost {
                        project_root: root,
                        go_executable: &host.tool,
                        go_sha256: &host.tool_sha,
                        scratch_parent: &host.scratch,
                    },
                    Path::new(command.get_program()),
                    pin,
                    inventories,
                )?;
                &observed
            } else {
                inventories
            };
            let executable = pin.executable_sha256.to_owned();
            project(
                root,
                tests,
                fortress_core::audit::GoCertificationWorkspace {
                    selected,
                    build_context,
                    collector: pin,
                },
                Box::new(move |bytes| run_collector(command, bytes, &executable)),
                version,
            )
            .map_err(|e| e.to_string())
        },
    )?;
    source.revalidate().map_err(|error| error.to_string())?;
    Ok(bundle)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CommandRegistration {
    #[serde(rename = "$schema")]
    schema: String,
    schema_version: u16,
    analyzer: Registration,
    compiler_sha256: String,
    sdk_sha256: String,
    inventory_sha256: String,
    evidence: PathBuf,
    evidence_sha256: String,
    #[serde(default, deserialize_with = "selected_domains")]
    domains: Option<DomainRegistration>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DomainRegistration {
    evidence: PathBuf,
    evidence_sha256: String,
    analyzer_sha256: String,
}

fn selected_domains<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> Result<Option<DomainRegistration>, D::Error> {
    DomainRegistration::deserialize(input).map(Some)
}

pub(super) struct SelectedCommandHost {
    registration: CommandRegistration,
    path: PathBuf,
    bytes: Vec<u8>,
    evidence: Vec<u8>,
    domains: Option<Vec<u8>>,
}

impl SelectedCommandHost {
    pub(super) fn read(root: &Path, path: &Path) -> Result<Self, String> {
        super::verifier_process::require_external_asset(path, root)?;
        let bytes = super::provider_command::read_bounded(path, REGISTRATION_LIMIT)?;
        let registration: CommandRegistration =
            parse_public_json(std::str::from_utf8(&bytes).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
        let r = &registration;
        if !matches!(
            (r.schema.as_str(), r.schema_version, r.domains.is_some()),
            ("urn:fortress:host:v1:go-named-commands", 1, false)
                | ("urn:fortress:host:v2:go-named-commands", 2, true)
        ) || r.analyzer.schema != SCHEMA
            || r.analyzer.schema_version != 1
        {
            return Err("UNSUPPORTED_GO_COMMAND_REGISTRATION".into());
        }
        super::verifier_process::require_external_asset(&r.analyzer.executable, root)?;
        super::verifier_process::require_external_asset(&r.evidence, root)?;
        let evidence = super::provider_command::read_bounded(&r.evidence, 1 << 20)?;
        if digest(&evidence) != r.evidence_sha256 {
            return Err("GO_COMMAND_EVIDENCE_MISMATCH".into());
        }
        let domains = if let Some(selection) = &r.domains {
            super::verifier_process::require_external_asset(&selection.evidence, root)?;
            let data = super::provider_command::read_bounded(&selection.evidence, 4 << 20)?;
            if digest(&data) != selection.evidence_sha256 {
                return Err("GO_COMMAND_DOMAIN_MISMATCH".into());
            }
            Some(data)
        } else {
            None
        };
        Ok(Self {
            domains,
            registration,
            path: path.to_owned(),
            bytes,
            evidence,
        })
    }

    pub(super) fn run<T>(
        &self,
        root: &Path,
        apply: impl FnOnce(
            &fortress_core::audit::go_commands::CommandHost<'_>,
            &mut dyn FnMut(&[u8]) -> Result<Vec<u8>, GoObservationError>,
        ) -> Result<T, fortress_core::audit::AuditError>,
    ) -> Result<T, String> {
        let r = &self.registration;
        let (_, context) = prepare_command(Mode::Legacy, &r.analyzer, &self.path, &self.bytes)?;
        let host = fortress_core::audit::go_commands::CommandHost {
            evidence: &self.evidence,
            domains: r.domains.as_ref().zip(self.domains.as_deref()).map(
                |(registration, bytes)| fortress_core::audit::go_commands::DomainEvidence {
                    bytes,
                    sha256: &registration.evidence_sha256,
                    analyzer_sha256: &registration.analyzer_sha256,
                },
            ),
            evidence_sha256: &r.evidence_sha256,
            compiler_sha256: &r.compiler_sha256,
            sdk_sha256: &r.sdk_sha256,
            inventory_sha256: &r.inventory_sha256,
            pin: GoCollectorPin {
                executable_sha256: &r.analyzer.executable_sha256,
                supervisor_context_sha256: &context,
                go_toolchain: &r.analyzer.toolchain,
            },
        };
        let output = apply(&host, &mut |wire| {
            super::verifier_process::require_external_asset(&r.analyzer.executable, root)
                .map_err(GoObservationError::Execution)?;
            let (mut command, current) =
                prepare_command(Mode::Legacy, &r.analyzer, &self.path, &self.bytes)
                    .map_err(GoObservationError::Execution)?;
            if current != context {
                return Err(GoObservationError::UnsupportedContext);
            }
            command.arg("--observe-go-command-source-v1");
            run_collector(command, wire, &r.analyzer.executable_sha256)
        })
        .map_err(|e| e.to_string())?;
        let current = Self::read(root, &self.path)?;
        if self.bytes != current.bytes
            || self.evidence != current.evidence
            || self.domains != current.domains
        {
            return Err("GO_COMMAND_HOST_CHANGED".into());
        }
        Ok(output)
    }
}

/// Uses an explicitly authorized host while selecting the complete root workspace.
pub(super) fn run_workspace_audit_auto<O: Write, E: Write>(
    arguments: &[String],
    output: &mut O,
    error: &mut E,
) -> io::Result<u8> {
    let [root, flag, registration, options @ ..] = arguments else {
        writeln!(
            error,
            "usage: fortress audit PROJECT (--go-host|--go-command-host) HOST_REGISTRATION [--format human|json]"
        )?;
        return Ok(super::EXIT_USAGE);
    };
    if !matches!(flag.as_str(), "--go-host" | "--go-command-host")
        || !matches!(options, [] | [_, _])
    {
        writeln!(
            error,
            "usage: fortress audit PROJECT (--go-host|--go-command-host) HOST_REGISTRATION [--format human|json]"
        )?;
        return Ok(super::EXIT_USAGE);
    }
    let result: Result<_, String> = (|| {
        let format = match options {
            [] => super::AuditFormat::Human,
            [flag, value] if flag == "--format" => {
                super::parse_audit_format(value).map_err(str::to_owned)?
            }
            _ => return Err("Unsupported Go audit arguments.".into()),
        };
        let registration = Path::new(registration);
        if flag == "--go-command-host" {
            let root = Path::new(root);
            let selected = SelectedCommandHost::read(root, registration)?;
            let audit = selected.run(root, |host, launch| {
                fortress_core::audit::go_commands::audit(root, host, launch)
            })?;
            return Ok((audit, format));
        }
        let mode = match workspace_host_mode(registration)? {
            9 => Mode::WorkspaceV9,
            8 => Mode::WorkspaceV8,
            7 => Mode::WorkspaceV7,
            _ => return Err("Unsupported Go workspace version".into()),
        };
        let audit = with_workspace_selection(
            Path::new(root),
            registration,
            mode,
            |root, selected, context, pin, command| {
                fortress_core::audit::audit_repository_with_go_workspace_version(
                    root,
                    selected,
                    context,
                    pin,
                    |bytes| run_collector(command, bytes, pin.executable_sha256),
                    mode.workspace_version()?,
                )
                .map_err(|e| e.to_string())
            },
        )?;
        Ok((audit, format))
    })();
    if flag == "--go-command-host"
        && let Err(failure) = &result
    {
        writeln!(error, "Go command audit failed: {}", readable_text(failure))?;
        return Ok(super::EXIT_USAGE);
    }
    write_workspace_audit(result, output, error)
}

fn run_workspace_audit_mode<O: Write, E: Write>(
    arguments: &[String],
    output: &mut O,
    error: &mut E,
    mode: Mode,
) -> io::Result<u8> {
    write_workspace_audit(collect_workspace_audit(arguments, mode), output, error)
}

fn write_workspace_audit(
    result: Result<(fortress_core::audit::AuditResult, super::AuditFormat), String>,
    output: &mut impl Write,
    error: &mut impl Write,
) -> io::Result<u8> {
    match result {
        Ok((result, format)) => {
            match format {
                super::AuditFormat::Human => write!(output, "{}", result.to_human())?,
                super::AuditFormat::Json => writeln!(
                    output,
                    "{}",
                    result.to_json_pretty().map_err(io::Error::other)?
                )?,
            }
            Ok(if result.is_success() {
                super::EXIT_SUCCESS
            } else {
                super::EXIT_VIOLATION
            })
        }
        Err(failure) => {
            writeln!(
                error,
                "Go workspace audit failed: {}\nusage: fortress audit PROJECT --go-workspace[-v5|-v6|-v7|-v8] HOST_REGISTRATION go.work ENTRY_PACKAGE TARGET_OS TARGET_ARCH [--format human|json]",
                readable_text(&failure)
            )?;
            Ok(super::EXIT_USAGE)
        }
    }
}

fn collect_workspace_audit(
    arguments: &[String],
    mode: Mode,
) -> Result<(fortress_core::audit::AuditResult, super::AuditFormat), String> {
    let [
        root,
        flag,
        registration,
        workspace,
        entry,
        target_os,
        target_arch,
        options @ ..,
    ] = arguments
    else {
        return Err(
            "An exact workspace, entry package and trusted host registration are required.".into(),
        );
    };
    let expected_flag = match mode {
        Mode::WorkspaceV5 => "--go-workspace-v5",
        Mode::WorkspaceV6 => "--go-workspace-v6",
        Mode::WorkspaceV7 => "--go-workspace-v7",
        Mode::WorkspaceV8 => "--go-workspace-v8",
        Mode::WorkspaceV9 => "--go-workspace-v9",
        _ => "--go-workspace",
    };
    if flag != expected_flag || workspace != "go.work" {
        return Err("The selected workspace must be the project root go.work.".into());
    }
    let format = match options {
        [] => super::AuditFormat::Human,
        [flag, value] if flag == "--format" => {
            super::parse_audit_format(value).map_err(str::to_owned)?
        }
        _ => return Err("Unsupported Go audit arguments.".into()),
    };
    let root = Path::new(root)
        .canonicalize()
        .map_err(|error| error.to_string())?;
    let members = selected_workspace_members(&root)?;
    let selected = members
        .iter()
        .map(|(directory, module_path)| GoWorkspaceMember {
            directory,
            module_path,
        })
        .collect::<Vec<_>>();
    let result = with_registered_collector(
        &root,
        Path::new(registration),
        mode,
        |context, pin, command| {
            let context = context.ok_or("UNSUPPORTED_COLLECTOR_REGISTRATION_VERSION")?;
            let selection = GoWorkspaceSelection {
                workspace_path: workspace,
                members: &selected,
                entry_path: entry,
                target_os,
                target_arch,
                comparison: None,
            };
            fortress_core::audit::audit_repository_with_go_workspace_version(
                &root,
                selection,
                context,
                pin,
                |bytes| run_collector(command, bytes, pin.executable_sha256),
                mode.workspace_version()?,
            )
            .map_err(|error| error.to_string())
        },
    )?;
    Ok((result, format))
}

fn workspace_projection(
    options: &[String],
) -> Result<Option<(NativeSourceProjection, &str)>, String> {
    Ok(match options {
        [] => None,
        [flag] if flag == "--dependencies" => None,
        [flag, path] => {
            let projection = NativeSourceProjection::from_flag(flag)
                .ok_or("UNSUPPORTED_GO_WORKSPACE_PROJECTION")?;
            if !is_canonical_relative_path(path) {
                return Err("INVALID_GO_WORKSPACE_SOURCE_PATH".into());
            }
            Some((projection, path.as_str()))
        }
        _ => return Err("UNSUPPORTED_GO_WORKSPACE_PROJECTION".into()),
    })
}
fn collect_workspace(arguments: &[String], mode: Mode) -> Result<Vec<u8>, String> {
    let [
        root,
        registration,
        workspace,
        entry,
        target_os,
        target_arch,
        options @ ..,
    ] = arguments
    else {
        return Err(
            "An exact workspace, entry package and trusted host registration are required.".into(),
        );
    };
    let dependencies = matches!(options, [flag] if flag == "--dependencies");
    if dependencies
        && matches!(
            mode,
            Mode::WorkspaceV5 | Mode::WorkspaceV6 | Mode::WorkspaceV7 | Mode::WorkspaceV8
        )
    {
        return Err("UNSUPPORTED_GO_WORKSPACE_V5_PROJECTION".into());
    }
    let projection = workspace_projection(options)?;
    if workspace != "go.work" {
        return Err("The selected workspace must be the project root go.work.".into());
    }
    let root = Path::new(root)
        .canonicalize()
        .map_err(|error| error.to_string())?;
    let members = selected_workspace_members(&root)?;
    let selected = members
        .iter()
        .map(|(directory, module_path)| GoWorkspaceMember {
            directory,
            module_path,
        })
        .collect::<Vec<_>>();
    with_registered_collector(
        &root,
        Path::new(registration),
        mode,
        |context, pin, command| {
            let context = context.ok_or("UNSUPPORTED_COLLECTOR_REGISTRATION_VERSION")?;
            let selection = GoWorkspaceSelection {
                workspace_path: workspace,
                members: &selected,
                entry_path: entry,
                target_os,
                target_arch,
                comparison: None,
            };
            if dependencies {
                return observe_go_workspace_dependencies(
                    &root,
                    selection,
                    context,
                    pin,
                    |bytes| run_collector(command, bytes, pin.executable_sha256),
                )
                .map_err(|error| error.to_string());
            }
            let result = if mode == Mode::WorkspaceV8 {
                observe_go_native_workspace_v8(&root, selection, context, pin, |bytes| {
                    run_collector(command, bytes, pin.executable_sha256)
                })
            } else if mode == Mode::WorkspaceV7 {
                observe_go_native_workspace_v7(&root, selection, context, pin, |bytes| {
                    run_collector(command, bytes, pin.executable_sha256)
                })
            } else if mode == Mode::WorkspaceV6 {
                observe_go_native_workspace_v6(&root, selection, context, pin, |bytes| {
                    run_collector(command, bytes, pin.executable_sha256)
                })
            } else if mode == Mode::WorkspaceV5 {
                observe_go_native_workspace_v5(&root, selection, context, pin, |bytes| {
                    run_collector(command, bytes, pin.executable_sha256)
                })
            } else {
                observe_go_native_workspace(&root, selection, context, pin, |bytes| {
                    run_collector(command, bytes, pin.executable_sha256)
                })
            }
            .map_err(|error| error.to_string())?;
            match projection {
                Some((projection, path)) => {
                    projection.encode(&root, path, NativeRegionInput::GoWorkspace(&result))
                }
                None => encode_observation(result),
            }
        },
    )
}

fn selected_workspace_members(root: &Path) -> Result<Vec<(String, String)>, String> {
    let source = fortress_core::audit::GoWorkspaceAuthoredSource::capture(root)
        .map_err(|e| e.to_string())?;
    Ok(workspace_members(&source))
}

fn workspace_members(
    source: &fortress_core::audit::GoWorkspaceAuthoredSource<'_>,
) -> Vec<(String, String)> {
    source
        .modules()
        .iter()
        .map(|member| {
            (
                member.directory().to_owned(),
                member.module_path().to_owned(),
            )
        })
        .collect()
}

fn run_mode<O: Write, E: Write>(
    arguments: &[String],
    output: &mut O,
    error: &mut E,
    mode: Mode,
) -> io::Result<u8> {
    match collect(arguments, mode) {
        Ok(bytes) => {
            super::write_projection(None, output, &bytes)?;
            Ok(super::EXIT_SUCCESS)
        }
        Err(failure) => {
            writeln!(
                error,
                "Go observation failed: {}\nusage: fortress psm {}",
                readable_text(&failure),
                mode.cli_usage()
            )?;
            Ok(super::EXIT_USAGE)
        }
    }
}

fn collect(arguments: &[String], mode: Mode) -> Result<Vec<u8>, String> {
    let [
        root,
        registration,
        directory,
        scope,
        version_or_entry,
        target_os,
        target_arch,
        compare @ ..,
    ] = arguments
    else {
        return Err(
            "Explicit source, trusted host registration and package context are required.".into(),
        );
    };
    let operation = parse_operation(mode, compare)?;
    let root = Path::new(root)
        .canonicalize()
        .map_err(|error| error.to_string())?;
    with_registered_collector(
        &root,
        Path::new(registration),
        mode,
        |build_context, pin, command| {
            let directory = if directory == "." { "" } else { directory };
            let launch = |bytes: &[u8]| run_collector(command, bytes, pin.executable_sha256);
            match (mode, build_context) {
                (Mode::Module, Some(context)) => {
                    let selection = GoModuleSelection {
                        directory,
                        module_path: scope,
                        entry_path: version_or_entry,
                        target_os,
                        target_arch,
                        comparison: None,
                    };
                    collect_module(&root, selection, context, operation, pin, launch)
                }
                (mode, context) => {
                    let selection = GoPackageSelection {
                        directory,
                        package_path: scope,
                        go_version: version_or_entry,
                        target_os,
                        target_arch,
                    };
                    match (mode, context) {
                        (Mode::Build, Some(context)) => {
                            let result =
                                observe_go_native_build(&root, selection, context, pin, launch)
                                    .map_err(|error| error.to_string())?;
                            encode_observation(result)
                        }
                        (Mode::Tests, Some(context)) => {
                            let result =
                                observe_go_native_tests(&root, selection, context, pin, launch)
                                    .map_err(|error| error.to_string())?;
                            encode_observation(result)
                        }
                        (Mode::Legacy, None) => {
                            let result = observe_go_native(&root, selection, pin, launch)
                                .map_err(|error| error.to_string())?;
                            if let ObservationOperation::Source(path, projection) = operation {
                                projection.encode(&root, path, NativeRegionInput::Go(&result))
                            } else {
                                encode_observation(result)
                            }
                        }
                        _ => Err("UNSUPPORTED_COLLECTOR_REGISTRATION_VERSION".into()),
                    }
                }
            }
        },
    )
}

pub(super) fn collect_program_callable(
    capture: &NativeProgramCapture<'_>,
    registration: &Path,
    selected: GoCallableSelection<'_>,
    body_registration: &Path,
    mode: super::native_program_command::Mode,
) -> Result<super::native_program_command::Collected, String> {
    use super::go_body_command::BodyWorkerEdition;
    use super::native_program_command::{Collected, Mode as ProgramMode};

    let edition = match mode {
        ProgramMode::Calls => BodyWorkerEdition::BoundCalls,
        ProgramMode::AbruptEvents => BodyWorkerEdition::AbruptControl,
        _ => BodyWorkerEdition::FirstOrder,
    };
    let root = capture.root();
    with_registered_collector(
        root,
        registration,
        Mode::Module,
        |context, module, command| {
            let context = context.ok_or("UNSUPPORTED_COLLECTOR_REGISTRATION_VERSION")?;
            super::go_body_command::with_registered_body_edition(
                root,
                body_registration,
                edition,
                |body, process| {
                    let host = GoCallableHost { module, body };
                    let module_exchange =
                        |bytes: &[u8]| run_collector(command, bytes, module.executable_sha256);
                    let body_exchange = |bytes: &[u8]| process.run(bytes);
                    if matches!(mode, ProgramMode::Calls) {
                        capture
                            .observe_go_calls(
                                selected,
                                context,
                                host,
                                module_exchange,
                                body_exchange,
                            )
                            .map(Collected::FiniteCall)
                    } else if matches!(mode, ProgramMode::AbruptEvents) {
                        capture
                            .observe_go_abrupt_control(
                                selected,
                                context,
                                host,
                                module_exchange,
                                body_exchange,
                            )
                            .map(Collected::Scalar)
                    } else {
                        capture
                            .observe_go(selected, context, host, module_exchange, body_exchange)
                            .map(Collected::Scalar)
                    }
                    .map_err(|error| error.to_string())
                },
            )
        },
    )
}

pub(super) fn observe_registered_authored_workspace_tests(
    root: &Path,
    registration: &Path,
    module_path: &str,
    package_path: &str,
    target_os: &str,
    target_arch: &str,
) -> Result<GoNativeTestObservation, String> {
    with_registered_collector(root, registration, Mode::Tests, |context, pin, command| {
        let context = context.ok_or("registered Go test context required")?;
        observe_go_authored_workspace_native_tests(
            root,
            module_path,
            package_path,
            (target_os, target_arch),
            context,
            pin,
            |bytes| run_collector(command, bytes, pin.executable_sha256),
        )
        .map_err(|error| error.to_string())
    })
}

pub(super) fn observe_registered_workspace_tests(
    root: &Path,
    registration: &Path,
    workspace: &GoNativeWorkspaceObservation,
    package: &str,
) -> Result<GoNativeTestObservation, String> {
    with_registered_collector(root, registration, Mode::Tests, |context, pin, command| {
        let context = context.ok_or("registered Go test context required")?;
        observe_go_workspace_native_tests(root, workspace, package, context, pin, |bytes| {
            run_collector(command, bytes, pin.executable_sha256)
        })
        .map_err(|error| error.to_string())
    })
}

/// Recheck the external registration and executable for every immutable view.
pub(super) fn selected_overlay_host(
    root: &Path,
    options: &std::collections::BTreeMap<&str, &str>,
) -> Result<Option<fortress_core::go_observation::GoOverlayHost>, String> {
    let path = |key: &str| options.get(key).map(PathBuf::from);
    let tests = super::certification_host(
        path("--go-test-host"),
        None,
        path("--go-tool"),
        options.get("--go-tool-sha").map(|v| (*v).to_owned()),
        path("--go-scratch"),
    )
    .map_err(|()| "Incomplete Go test host selection")?;
    let Some(registration) = path("--go-host") else {
        return if tests.is_some() {
            Err("Go test selection requires --go-host".into())
        } else {
            Ok(None)
        };
    };
    let root = root.canonicalize().map_err(|e| e.to_string())?;
    let host = overlay_host(&root, &registration)?;
    let Some(tests) = tests else {
        return Ok(Some(host));
    };
    let expected = selection_identity(&root, &registration, &tests)?;
    Ok(Some(host.with_test_selection(
        expected.clone(),
        move |view| {
            if selection_identity(&root, &registration, &tests)? != expected {
                return Err("SOURCE_DRIFT: Go selection changed".into());
            }
            let selected =
                super::go_native_suite::with_staged_view(view, &tests.scratch, |stage| {
                    super::projection_command::static_workspace(
                        stage,
                        &registration,
                        &tests,
                        |_, prepared, toolchain, inventories, _, _, version| {
                            if version != 9 || prepared.source_view_digest() != view.digest() {
                                return Err(fortress_core::audit::AuditError::InputMismatch(
                                    "Go selection requires the exact v9 source".into(),
                                ));
                            }
                            Ok((toolchain.to_owned(), inventories.to_vec()))
                        },
                    )
                })?;
            if selection_identity(&root, &registration, &tests)? != expected {
                return Err("SOURCE_DRIFT: Go selection changed".into());
            }
            Ok(selected)
        },
    )))
}

fn selection_identity(
    root: &Path,
    registration: &Path,
    tests: &super::GoCertificationHost,
) -> Result<String, String> {
    super::verifier_process::require_external_asset(&tests.tool, root)?;
    super::verifier_process::require_external_asset(&tests.scratch, root)?;
    if fortress_core::heavy_admission::DirectoryIdentity::capture(root)
        .and_then(|identity| identity.matches(&tests.scratch))
        .map_err(|error| error.to_string())?
    {
        return Err("Go scratch directory must be outside the project".into());
    }
    with_registered_collector(
        root,
        registration,
        Mode::WorkspaceV9,
        |build, analysis, _| {
            with_registered_collector(root, &tests.registration, Mode::Tests, |context, pin, _| {
                Ok(digest(
                    &serde_json::to_vec(&(analysis, build, pin, context, &tests.tool_sha))
                        .map_err(|e| e.to_string())?,
                ))
            })
        },
    )
}

fn overlay_host(
    root: &Path,
    registration: &Path,
) -> Result<fortress_core::go_observation::GoOverlayHost, String> {
    with_registered_collector(root, registration, Mode::WorkspaceV9, |context, pin, _| {
        let root = root.to_owned();
        let registration = registration.to_owned();
        let build = context.ok_or("MISSING_GO_BUILD_CONTEXT")?;
        let expected = serde_json::to_vec(&(pin, &build)).map_err(|e| e.to_string())?;
        Ok(fortress_core::go_observation::GoOverlayHost::new(
            build,
            pin,
            move |bytes| {
                with_registered_collector(
                    &root,
                    &registration,
                    Mode::WorkspaceV9,
                    |context, selected, command| {
                        if serde_json::to_vec(&(selected, context)).map_err(|e| e.to_string())?
                            != expected
                        {
                            return Err(
                                "SOURCE_DRIFT: Go overlay collector registration changed".into()
                            );
                        }
                        run_collector(command, bytes, selected.executable_sha256)
                            .map_err(|e| e.to_string())
                    },
                )
                .map_err(GoObservationError::Execution)
            },
        ))
    })
}

fn with_registered_collector<T>(
    root: &Path,
    registration: &Path,
    mode: Mode,
    run: impl FnOnce(Option<GoBuildContext>, &GoCollectorPin<'_>, Command) -> Result<T, String>,
) -> Result<T, String> {
    super::verifier_process::require_external_asset(registration, root)?;
    let registration_bytes =
        super::provider_command::read_bounded(registration, REGISTRATION_LIMIT)?;
    let (declared, build_context) = parse_registration(&registration_bytes, mode)?;
    super::verifier_process::require_external_asset(&declared.executable, root)?;
    let (command, host_context_sha256) =
        prepare_command(mode, &declared, registration, &registration_bytes)?;
    let pin = GoCollectorPin {
        executable_sha256: &declared.executable_sha256,
        supervisor_context_sha256: &host_context_sha256,
        go_toolchain: &declared.toolchain,
    };
    let output = run(build_context, &pin, command)?;
    super::verifier_process::require_external_asset(registration, root)?;
    if super::provider_command::read_bounded(registration, REGISTRATION_LIMIT)?
        != registration_bytes
    {
        return Err("SOURCE_DRIFT: Native collector registration changed.".into());
    }
    Ok(output)
}

fn encode_observation(observation: impl Serialize) -> Result<Vec<u8>, String> {
    let projection = serde_json::to_value(observation).map_err(|error| error.to_string())?;
    canonical(&projection).map_err(|error| error.to_string())
}

enum ObservationOperation<'a> {
    Observe(Option<GoTypeComparison>),
    Source(&'a str, NativeSourceProjection),
    Dependencies,
    DependencyIntent,
    AuthoredReturn {
        function: &'a str,
        body_registration: &'a Path,
        call_returns: bool,
    },
}

fn parse_operation(mode: Mode, options: &[String]) -> Result<ObservationOperation<'_>, String> {
    match (mode, options) {
        (_, []) => Ok(ObservationOperation::Observe(None)),
        (Mode::Legacy | Mode::Module, [flag, path])
            if let Some(projection) = NativeSourceProjection::from_flag(flag) =>
        {
            let extension = Path::new(path).extension().and_then(std::ffi::OsStr::to_str);
            if !is_canonical_relative_path(path) || !matches!(extension, Some("go")) {
                return Err("Source regions require a canonical repository-relative Go file.".into());
            }
            Ok(ObservationOperation::Source(path, projection))
        }
        (Mode::Module, [flag]) if flag == "--dependencies" => Ok(ObservationOperation::Dependencies),
        (Mode::Module, [flag]) if flag == "--dependency-intent" => Ok(ObservationOperation::DependencyIntent),
        (Mode::Module, [flag, function, body_registration])
            if matches!(flag.as_str(), "--authored-return" | "--authored-call-return")
                && !function.is_empty()
                && !function.starts_with('-')
                && Path::new(body_registration).is_absolute() =>
        {
            Ok(ObservationOperation::AuthoredReturn { function, body_registration: Path::new(body_registration), call_returns: flag == "--authored-call-return" })
        }
        (Mode::Module, [flag, ..]) if matches!(flag.as_str(), "--authored-return" | "--authored-call-return") => {
            Err("An authored return requires one function and an absolute trusted body registration path.".into())
        }
        (Mode::Module, [left_package, left_type, right_package, right_type]) => {
            Ok(ObservationOperation::Observe(Some(GoTypeComparison {
                left: GoTypeSelector {
                    package_path: left_package.clone(),
                    name: left_type.clone(),
                },
                right: GoTypeSelector {
                    package_path: right_package.clone(),
                    name: right_type.clone(),
                },
            })))
        }
        (Mode::Module, _) => {
            Err("An explicit type comparison requires two complete selectors.".into())
        }
        _ => Err(
            "Explicit source, trusted host registration and package context are required.".into(),
        ),
    }
}

fn collect_module(
    root: &Path,
    selection: GoModuleSelection<'_>,
    context: GoBuildContext,
    operation: ObservationOperation<'_>,
    pin: &GoCollectorPin<'_>,
    launch: impl FnOnce(&[u8]) -> Result<Vec<u8>, GoObservationError>,
) -> Result<Vec<u8>, String> {
    match operation {
        ObservationOperation::Source(path, projection) => {
            let result = observe_go_native_module(root, selection, context, pin, launch)
                .map_err(|error| error.to_string())?;
            projection.encode(root, path, NativeRegionInput::GoModule(&result))
        }
        ObservationOperation::Observe(comparison) => {
            let selection = GoModuleSelection {
                comparison: comparison.as_ref(),
                ..selection
            };
            let result = observe_go_native_module(root, selection, context, pin, launch)
                .map_err(|error| error.to_string())?;
            encode_observation(result)
        }
        ObservationOperation::Dependencies => {
            observe_go_module_dependencies(root, selection, context, pin, launch)
                .map_err(|error| error.to_string())
        }
        ObservationOperation::DependencyIntent => {
            observe_go_module_dependency_intent(root, selection, context, pin, launch)
                .map_err(|error| error.to_string())
        }
        ObservationOperation::AuthoredReturn {
            function,
            body_registration,
            call_returns,
        } => super::go_body_command::with_registered_body_mode(
            root,
            body_registration,
            call_returns,
            |body, process| {
                let selected = GoCallableSelection {
                    module: selection,
                    function,
                };
                let host = GoCallableHost { module: pin, body };
                let launch_body = |bytes: &[u8]| process.run(bytes);
                if call_returns {
                    observe_go_authored_call_return(
                        root,
                        selected,
                        context,
                        host,
                        launch,
                        launch_body,
                    )
                    .map_err(|error| error.to_string())
                    .and_then(|report| super::native_return_command::serialize_call_return(&report))
                } else {
                    observe_go_authored_native_return(
                        root,
                        selected,
                        context,
                        host,
                        launch,
                        launch_body,
                    )
                    .map_err(|error| error.to_string())
                    .and_then(|report| super::native_return_command::serialize(&report))
                }
            },
        ),
    }
}

fn prepare_command(
    mode: Mode,
    declared: &Registration,
    registration: &Path,
    registration_bytes: &[u8],
) -> Result<(Command, String), String> {
    let host_directory = registration
        .parent()
        .ok_or("Host registration needs an external working directory.")?;
    let mut command = Command::new(&declared.executable);
    match mode {
        Mode::Legacy => {}
        Mode::Build => {
            command.arg("--select-build-go");
        }
        Mode::Module
        | Mode::Workspace
        | Mode::WorkspaceV5
        | Mode::WorkspaceV6
        | Mode::WorkspaceV7
        | Mode::WorkspaceV8
        | Mode::WorkspaceV9
        | Mode::Tests => {
            if !matches!(
                (
                    std::env::consts::OS,
                    std::env::consts::ARCH,
                    declared.toolchain.as_str()
                ),
                ("windows", "x86_64", "go1.22.12") | ("linux", "x86_64", "go1.22.2")
            ) {
                return Err(match mode {
                    Mode::Module => "UNSUPPORTED_GO_MODULE_HOST_TOOLCHAIN",
                    Mode::Workspace
                    | Mode::WorkspaceV5
                    | Mode::WorkspaceV6
                    | Mode::WorkspaceV7
                    | Mode::WorkspaceV8
                    | Mode::WorkspaceV9 => "UNSUPPORTED_GO_WORKSPACE_HOST_TOOLCHAIN",
                    Mode::Tests => "UNSUPPORTED_GO_TEST_HOST_TOOLCHAIN",
                    Mode::Legacy | Mode::Build => unreachable!(),
                }
                .into());
            }
            command.arg(match mode {
                Mode::Module => "--observe-go-module",
                Mode::Workspace => "--observe-go-workspace",
                Mode::WorkspaceV5 => "--observe-go-workspace-v5",
                Mode::WorkspaceV6 => "--observe-go-workspace-v6",
                Mode::WorkspaceV7 => "--observe-go-workspace-v7",
                Mode::WorkspaceV8 => "--observe-go-workspace-v8",
                Mode::WorkspaceV9 => "--observe-go-workspace-v9",
                Mode::Tests => "--observe-go-tests",
                Mode::Legacy | Mode::Build => unreachable!(),
            });
        }
    }
    command
        .env_clear()
        .current_dir(host_directory)
        .envs(ENVIRONMENT);
    #[cfg(windows)]
    let system_root = std::env::var("SystemRoot").ok();
    #[cfg(not(windows))]
    let system_root: Option<String> = None;
    if let Some(value) = &system_root {
        command.env("SystemRoot", value);
    }
    let host_context = json!({
        "format": mode.format(),
        "registration_sha256": digest(registration_bytes),
        "transport": "bounded_one_shot_stdio",
        "timeout_ms": TIMEOUT.as_millis(),
        "host_os": std::env::consts::OS,
        "host_arch": std::env::consts::ARCH,
        "environment": ENVIRONMENT,
        "system_root_sha256": system_root.as_ref().map(|root| digest(root.as_bytes())),
    });
    let host_context_sha256 = digest(&canonical(&host_context).map_err(|error| error.to_string())?);
    Ok((command, host_context_sha256))
}

fn parse_registration(
    bytes: &[u8],
    mode: Mode,
) -> Result<(Registration, Option<GoBuildContext>), String> {
    admit_json(
        bytes,
        JsonAdmissionLimits {
            bytes: REGISTRATION_LIMIT,
            depth: 4,
            nodes: if mode == Mode::Legacy { 32 } else { 80 },
            token_bytes: 4096,
        },
    )
    .map_err(|error| error.to_string())?;
    let json = std::str::from_utf8(bytes).map_err(|error| error.to_string())?;
    if mode == Mode::Legacy {
        let declared: Registration = parse_public_json(json).map_err(|error| error.to_string())?;
        if declared.schema != SCHEMA || declared.schema_version != 1 {
            return Err("UNSUPPORTED_COLLECTOR_REGISTRATION_VERSION".into());
        }
        return Ok((declared, None));
    }
    let declared: BuildRegistration = parse_public_json(json).map_err(|error| error.to_string())?;
    let (schema, version) = match mode {
        Mode::Module => (MODULE_SCHEMA, 3),
        Mode::Workspace => (WORKSPACE_SCHEMA, 4),
        Mode::WorkspaceV5 => (WORKSPACE_V5_SCHEMA, 5),
        Mode::WorkspaceV6 => (WORKSPACE_V6_SCHEMA, 6),
        Mode::WorkspaceV7 => (WORKSPACE_V7_SCHEMA, 7),
        Mode::WorkspaceV8 => (WORKSPACE_V8_SCHEMA, 8),
        Mode::WorkspaceV9 => (WORKSPACE_V9_SCHEMA, 9),
        Mode::Tests => (TEST_SCHEMA, 1),
        Mode::Build | Mode::Legacy => (BUILD_SCHEMA, 2),
    };
    if declared.schema != schema || declared.schema_version != version {
        return Err("UNSUPPORTED_COLLECTOR_REGISTRATION_VERSION".into());
    }
    Ok((
        Registration {
            schema: declared.schema,
            schema_version: declared.schema_version,
            executable: declared.executable,
            executable_sha256: declared.executable_sha256,
            toolchain: declared.toolchain,
        },
        Some(declared.build_context),
    ))
}

fn run_collector(
    command: Command,
    input: &[u8],
    executable_ref: &str,
) -> Result<Vec<u8>, GoObservationError> {
    let (output, status) =
        super::verifier_process::run_pinned_input(command, input.to_vec(), TIMEOUT, executable_ref)
            .map_err(|error| GoObservationError::Execution(error.code))?;
    if status != 0 {
        return Err(GoObservationError::Execution(
            "NATIVE_COLLECTOR_EXIT_FAILURE".into(),
        ));
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `T-GO-AUTHORED-HOST-OPTIONS-001`
    /// Fortress classification: infrastructure
    #[test]
    fn authored_return_requires_a_complete_separate_host_selection() {
        let body = std::env::current_dir()
            .unwrap()
            .join("body-registration.json");
        let registration = body.to_str().unwrap();
        for (flag, composed) in [
            ("--authored-return", false),
            ("--authored-call-return", true),
        ] {
            let arguments = [flag, "Keep", registration].map(str::to_owned);
            assert!(matches!(
                parse_operation(Mode::Module, &arguments).unwrap(),
                ObservationOperation::AuthoredReturn { function: "Keep", body_registration, call_returns }
                    if body_registration == body && call_returns == composed
            ));
            assert!(parse_operation(Mode::Module, &arguments[..2]).is_err());
            assert!(parse_operation(Mode::Build, &arguments).is_err());
            for tail in [
                [flag, "Keep", "relative.json"],
                [flag, "--dependencies", registration],
            ] {
                assert!(parse_operation(Mode::Module, &tail.map(str::to_owned)).is_err());
            }
        }
    }

    /// `T-GO-MODULE-OPTIONS-LEGACY-001`
    /// Fortress classification: infrastructure
    #[test]
    fn module_options_keep_the_existing_empty_dependency_and_type_modes() {
        for mode in [Mode::Legacy, Mode::Build, Mode::Tests] {
            assert!(matches!(
                parse_operation(mode, &[]).unwrap(),
                ObservationOperation::Observe(None)
            ));
        }
        assert!(matches!(
            parse_operation(Mode::Module, &[]).unwrap(),
            ObservationOperation::Observe(None)
        ));
        assert!(matches!(
            parse_operation(Mode::Module, &["--dependencies".into()]).unwrap(),
            ObservationOperation::Dependencies
        ));
        let selectors = ["example.test/left", "First", "example.test/right", "Second"];
        let ObservationOperation::Observe(Some(comparison)) =
            parse_operation(Mode::Module, &selectors.map(str::to_owned)).unwrap()
        else {
            panic!("explicit type selectors must retain their original dispatch");
        };
        assert_eq!(comparison.left.package_path, selectors[0]);
        assert_eq!(comparison.left.name, selectors[1]);
        assert_eq!(comparison.right.package_path, selectors[2]);
        assert_eq!(comparison.right.name, selectors[3]);
    }
}
