//! Original-source composition of the existing native environment observations.

use std::io::{self, Write};
use std::path::{Path, PathBuf};

use fortress_core::audit::{CapturedNativeEnvironmentObservation, NativeProgramCapture};
use fortress_core::go_observation::GoPackageSelection;
use fortress_core::portable::{canonical, digest};
use fortress_core::state_effect_analysis::STATE_EFFECT_ANALYSIS_SCHEMA;
use fortress_core::wire::{
    JsonAdmissionLimits, admit_json, parse_strict_json_bytes, readable_text,
};
use serde::Deserialize;
use serde_json::json;

const REGISTRATION_SCHEMA: &str = "urn:fortress:host:v1:environment-composition";
const REPORT_SCHEMA: &str = "urn:fortress:derived:v1:environment-composition";
const LIMIT: usize = 16 * 1024;
const MAX_OBSERVATIONS: usize = 8;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Registration {
    #[serde(rename = "$schema")]
    schema: String,
    schema_version: u16,
    observations: Vec<Selection>,
}

#[derive(Deserialize)]
#[serde(tag = "language", rename_all = "lowercase", deny_unknown_fields)]
enum Selection {
    Go {
        registration: PathBuf,
        source_path: String,
        directory: String,
        package_path: String,
        go_version: String,
        target_os: String,
        target_arch: String,
    },
    Python {
        registration: PathBuf,
        root_scope: PathBuf,
        root_scope_ref: String,
    },
}

impl Selection {
    fn observe(
        &self,
        capture: &NativeProgramCapture<'_>,
    ) -> Result<CapturedNativeEnvironmentObservation, String> {
        match self {
            Self::Go {
                registration,
                source_path,
                directory,
                package_path,
                go_version,
                target_os,
                target_arch,
            } => super::go_fs_command::collect_composed_environment(
                capture,
                registration,
                GoPackageSelection {
                    directory: if directory == "." { "" } else { directory },
                    package_path,
                    go_version,
                    target_os,
                    target_arch,
                },
                source_path,
            ),
            Self::Python {
                registration,
                root_scope,
                root_scope_ref,
            } => super::python_fs_command::collect_composed_environment(
                capture,
                registration,
                root_scope,
                root_scope_ref,
            ),
        }
    }
}

pub(super) fn run<O: Write, E: Write>(
    arguments: &[String],
    output: &mut O,
    error: &mut E,
) -> io::Result<u8> {
    match collect(arguments) {
        Ok(bytes) => {
            super::write_projection(None, output, &bytes)?;
            Ok(super::EXIT_SUCCESS)
        }
        Err(cause) => {
            writeln!(
                error,
                "Native environment composition failed: {}",
                readable_text(&cause)
            )?;
            Ok(super::EXIT_USAGE)
        }
    }
}

fn collect(arguments: &[String]) -> Result<Vec<u8>, String> {
    let [root, configuration, expected] = arguments else {
        return Err("usage: fortress state-effect --compose-environment-effects project registration sha256".into());
    };
    let root = Path::new(root)
        .canonicalize()
        .map_err(|cause| cause.to_string())?;
    let configuration = Path::new(configuration);
    let read = || {
        super::verifier_process::require_external_asset(configuration, &root)?;
        super::provider_command::read_bounded(configuration, LIMIT)
    };
    let bytes = read()?;
    if digest(&bytes) != *expected {
        return Err("ENVIRONMENT_COMPOSITION_REGISTRATION_DIGEST_MISMATCH".into());
    }
    admit_json(
        &bytes,
        JsonAdmissionLimits {
            bytes: LIMIT,
            depth: 5,
            nodes: 192,
            token_bytes: 4096,
        },
    )
    .map_err(|cause| cause.to_string())?;
    let registration: Registration =
        parse_strict_json_bytes(&bytes).map_err(|cause| cause.to_string())?;
    if registration.schema != REGISTRATION_SCHEMA || registration.schema_version != 1 {
        return Err("UNSUPPORTED_ENVIRONMENT_COMPOSITION_REGISTRATION".into());
    }
    if registration.observations.is_empty() || registration.observations.len() > MAX_OBSERVATIONS {
        return Err("ENVIRONMENT_COMPOSITION_SELECTION_LIMIT".into());
    }
    let capture = NativeProgramCapture::capture_for_environment_effects(&root)
        .map_err(|cause| cause.to_string())?;
    let observed = registration
        .observations
        .iter()
        .map(|selection| selection.observe(&capture))
        .collect::<Result<Vec<_>, _>>()?;
    let selected = observed.iter().collect::<Vec<_>>();
    let analysis = capture
        .compose_environment_effects(&selected)
        .map_err(|cause| cause.to_string())?;
    let rust = analysis.rust().model();
    let rust_digest = rust.digest().map_err(|cause| cause.to_string())?;
    let report = canonical(&json!({
        "$schema": REPORT_SCHEMA, "schema_version": 1,
        "scope": "RUST_EFFECT_ANALYSIS_WITH_SELECTED_NATIVE_ENVIRONMENT_SITES",
        "rust": {"schema": STATE_EFFECT_ANALYSIS_SCHEMA, "digest": rust_digest},
        "observed": analysis,
        "runtime_execution": "NOT_RUN", "canonical_conformance": "NOT_EVALUATED",
        "native_whole_operation_upper_bound": "UNKNOWN",
    }))
    .map_err(|cause| cause.to_string())?;
    if report.len() > 4 * 1024 * 1024 {
        return Err("ENVIRONMENT_COMPOSITION_REPORT_LIMIT".into());
    }
    if read()? != bytes {
        return Err("SOURCE_DRIFT: Native environment registration changed.".into());
    }
    Ok(report)
}
