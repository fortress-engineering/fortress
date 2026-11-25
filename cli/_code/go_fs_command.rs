//! Explicit stdio host for the pinned Go filesystem observer.

use std::io::{self, Write};
use std::path::{Path, PathBuf};

use fortress_core::audit::{CapturedNativeEnvironmentObservation, NativeProgramCapture};
use fortress_core::go_observation::{
    GoCollectorPin, GoFilesystemHost, GoFilesystemLibraryPin, GoPackageSelection,
    observe_go_environment_policy, observe_go_environment_reads, observe_go_filesystem_effects,
    observe_go_filesystem_policy,
};
use fortress_core::portable::{canonical, digest};
use fortress_core::wire::{
    JsonAdmissionLimits, admit_json, parse_strict_json_bytes, readable_text,
};
use serde::Deserialize;
use serde_json::json;

use super::go_body_command::{BodyLaunch, ENVIRONMENT, TIMEOUT, prepare_native_go_launch};
use super::provider_command::read_bounded;
use super::verifier_process::require_external_asset;

const SCHEMA: &str = "urn:fortress:host:v1:go-filesystem-registration";
const RECIPE: &str = "INSTALLED_STDLIB_GC_NO_CGO_V1";
const FILESYSTEM_MODE: &str = "--observe-go-filesystem";
const ENVIRONMENT_MODE: &str = "--observe-go-environment-read";
const REGISTRATION_LIMIT: usize = 16 * 1024;
const USAGE: &str = "fortress psm --observe-go-filesystem project host-registration directory package-path go-version target-os target-arch [--policy source-path]";

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Mode {
    Filesystem,
    EnvironmentRead,
}

impl Mode {
    pub(super) fn from_flag(flag: &str) -> Option<Self> {
        match flag {
            FILESYSTEM_MODE => Some(Self::Filesystem),
            ENVIRONMENT_MODE => Some(Self::EnvironmentRead),
            _ => None,
        }
    }

    const fn selected(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Self::Filesystem => (
                FILESYSTEM_MODE,
                SCHEMA,
                "pinned-go-filesystem-collector-host-v1",
            ),
            Self::EnvironmentRead => (
                ENVIRONMENT_MODE,
                "urn:fortress:host:v1:go-environment-read-registration",
                "pinned-go-environment-read-collector-host-v1",
            ),
        }
    }

    const fn message(self) -> (&'static str, &'static str) {
        match self {
            Self::Filesystem => ("Go filesystem observation failed", USAGE),
            Self::EnvironmentRead => (
                "Go environment read observation failed",
                "fortress psm --observe-go-environment-read project host-registration directory package-path go-version target-os target-arch [--policy source-path]",
            ),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Registration {
    #[serde(rename = "$schema")]
    schema: String,
    schema_version: u16,
    executable: PathBuf,
    executable_sha256: String,
    toolchain: String,
    package_source_ref: String,
    export_set_ref: String,
    preparation: String,
}

pub(super) fn run<O: Write, E: Write>(
    mode: Mode,
    arguments: &[String],
    output: &mut O,
    error: &mut E,
) -> io::Result<u8> {
    match collect(mode, arguments) {
        Ok(bytes) => {
            super::write_projection(None, output, &bytes)?;
            Ok(super::EXIT_SUCCESS)
        }
        Err(failure) => {
            let (summary, usage) = mode.message();
            writeln!(
                error,
                "{summary}: {}\nusage: {usage}",
                readable_text(&failure)
            )?;
            Ok(super::EXIT_USAGE)
        }
    }
}

fn collect(mode: Mode, arguments: &[String]) -> Result<Vec<u8>, String> {
    let [
        root,
        registration,
        directory,
        package_path,
        go_version,
        target_os,
        target_arch,
        extras @ ..,
    ] = arguments
    else {
        return Err(
            "An exact project, external registration and target context are required.".into(),
        );
    };
    let policy_source = match extras {
        [] => None,
        [flag, path] if flag == "--policy" => Some(path.as_str()),
        _ => return Err("Expected an optional exact authored policy source selection.".into()),
    };
    let root = Path::new(root)
        .canonicalize()
        .map_err(|failure| failure.to_string())?;
    let registration = Path::new(registration);
    let selection = GoPackageSelection {
        directory: if directory == "." { "" } else { directory },
        package_path,
        go_version,
        target_os,
        target_arch,
    };
    with_effect_host(mode, &root, registration, |host, launch| {
        let dispatch = |request: &[u8]| launch.run(request);
        let value = match (mode, policy_source) {
            (Mode::EnvironmentRead, Some(path)) => serde_json::to_value(
                observe_go_environment_policy(&root, path, selection, host, dispatch)
                    .map_err(|failure| failure.to_string())?,
            ),
            (Mode::EnvironmentRead, None) => serde_json::to_value(
                observe_go_environment_reads(&root, selection, host, dispatch)
                    .map_err(|failure| failure.to_string())?,
            ),
            (Mode::Filesystem, Some(path)) => serde_json::to_value(
                observe_go_filesystem_policy(&root, path, selection, host, dispatch)
                    .map_err(|failure| failure.to_string())?,
            ),
            (Mode::Filesystem, None) => serde_json::to_value(
                observe_go_filesystem_effects(&root, selection, host, dispatch)
                    .map_err(|failure| failure.to_string())?,
            ),
        }
        .map_err(|failure| failure.to_string())?;
        canonical(&value).map_err(|failure| failure.to_string())
    })
}

pub(super) fn collect_composed_environment(
    capture: &NativeProgramCapture<'_>,
    registration: &Path,
    selection: GoPackageSelection<'_>,
    source_path: &str,
) -> Result<CapturedNativeEnvironmentObservation, String> {
    with_effect_host(
        Mode::EnvironmentRead,
        capture.root(),
        registration,
        |host, launch| {
            capture
                .observe_go_environment(source_path, selection, host, |bytes| launch.run(bytes))
                .map_err(|error| error.to_string())
        },
    )
}

fn with_effect_host<T>(
    mode: Mode,
    root: &Path,
    registration: &Path,
    observe: impl FnOnce(GoFilesystemHost<'_>, BodyLaunch<'_>) -> Result<T, String>,
) -> Result<T, String> {
    let (worker_mode, schema, host_format) = mode.selected();
    let (declared, original) = load_registration(root, registration, schema)?;
    require_external_asset(&declared.executable, root)?;
    let host_directory = registration
        .parent()
        .ok_or("Missing registration directory")?;
    let (launch, system_root) = prepare_native_go_launch(
        &declared.executable,
        &declared.executable_sha256,
        host_directory,
        worker_mode,
    );
    let context = canonical(&json!({
        "format":host_format,
        "registration_ref":digest(&original),
        "transport":"bounded_one_shot_stdio",
        "selected_mode": worker_mode,
        "timeout_ms":TIMEOUT.as_millis(),
        "environment":ENVIRONMENT,
        "host_os":std::env::consts::OS,
        "host_arch":std::env::consts::ARCH,
        "system_root_ref":system_root.as_ref().map(|path| digest(path.as_bytes())),
    }))
    .map_err(|failure| failure.to_string())?;
    let pin = GoCollectorPin {
        executable_sha256: &declared.executable_sha256,
        supervisor_context_sha256: &digest(&context),
        go_toolchain: &declared.toolchain,
    };
    let host = GoFilesystemHost {
        collector: &pin,
        library: GoFilesystemLibraryPin {
            package_source_ref: &declared.package_source_ref,
            export_set_ref: &declared.export_set_ref,
        },
    };
    let result = observe(host, launch)?;
    require_external_asset(registration, root)?;
    if read_bounded(registration, REGISTRATION_LIMIT)? != original {
        return Err("SOURCE_DRIFT: Native collector registration changed.".into());
    }
    Ok(result)
}

fn load_registration(
    root: &Path,
    registration: &Path,
    schema: &str,
) -> Result<(Registration, Vec<u8>), String> {
    require_external_asset(registration, root)?;
    let original = read_bounded(registration, REGISTRATION_LIMIT)?;
    admit_json(
        &original,
        JsonAdmissionLimits {
            bytes: REGISTRATION_LIMIT,
            depth: 4,
            nodes: 48,
            token_bytes: 4096,
        },
    )
    .map_err(|failure| failure.to_string())?;
    let declared: Registration =
        parse_strict_json_bytes(&original).map_err(|failure| failure.to_string())?;
    if declared.schema != schema || declared.schema_version != 1 || declared.preparation != RECIPE {
        return Err(if schema == SCHEMA {
            "UNSUPPORTED_FILESYSTEM_REGISTRATION_CONTEXT".into()
        } else {
            "UNSUPPORTED_NATIVE_EFFECT_REGISTRATION_CONTEXT".into()
        });
    }
    Ok((declared, original))
}
