//! Exact physical bindings for explicitly selected Python project metadata.

use std::path::Path;

use serde::Serialize;

use crate::affected_analysis::sha256;
use crate::native_observation::{NativeSource, NativeSourceError};
use crate::observation::is_canonical_relative_path;
use crate::source_architecture::python_project_metadata::{
    DependencyGroups, PythonProjectMetadata, inspect_groups, inspect_pyproject,
};

const SCHEMA: &str = "urn:fortress:derived:v1:python-project-metadata";
const FILE_NAME: &str = "pyproject.toml";
const MAX_SELECTED_PATH_BYTES: usize = 4096;

#[derive(Serialize)]
struct MetadataFile {
    path: String,
    sha256: String,
}

/// Static declarations and named metadata files in one exact observed source generation.
#[derive(Serialize)]
pub struct PythonProjectObservation {
    #[serde(rename = "$schema")]
    schema: &'static str,
    schema_version: u16,
    scope: &'static str,
    source_fingerprint: String,
    source_view_digest: String,
    source_manifest_digest: String,
    authority_digest: String,
    manifest_path: String,
    manifest_sha256: Option<String>,
    metadata: PythonProjectMetadata,
    lock_files: Vec<MetadataFile>,
    environment_marker: Option<MetadataFile>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dependency_groups: Option<DependencyGroups>,
    runtime_selection: &'static str,
}

/// Inability to produce an exact physical metadata observation.
#[derive(Debug)]
pub enum PythonProjectObservationError {
    /// The selected path was outside the portable pyproject.toml scope.
    InvalidManifestPath,
    /// The physical inventory or original project authority was unavailable.
    SourceUnavailable(String),
    /// The physical source or directory changed during inspection.
    SourceChanged,
    /// Too many sibling locks, or a path outside the wire limit.
    LockInventoryLimit,
}

impl std::fmt::Display for PythonProjectObservationError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidManifestPath => {
                formatter.write_str("INVALID_PYTHON_PROJECT_MANIFEST_PATH")
            }
            Self::SourceUnavailable(detail) => {
                write!(formatter, "PYTHON_PROJECT_SOURCE_UNAVAILABLE: {detail}")
            }
            Self::LockInventoryLimit => formatter.write_str("PYTHON_LOCK_INVENTORY_LIMIT"),
            Self::SourceChanged => formatter.write_str("PYTHON_PROJECT_SOURCE_CHANGED"),
        }
    }
}

impl std::error::Error for PythonProjectObservationError {}

impl From<NativeSourceError> for PythonProjectObservationError {
    fn from(error: NativeSourceError) -> Self {
        match error {
            NativeSourceError::Unavailable(detail) => Self::SourceUnavailable(detail),
            NativeSourceError::Changed => Self::SourceChanged,
        }
    }
}

/// Describes source declarations without evaluating a build backend or selecting a runtime.
///
/// The selected manifest may be absent. Conventional sibling lock files and a
/// colocated .venv/pyvenv.cfg are reported only as exact ordinary source bytes.
/// No lock resolution, backend execution, runtime activation, or application
/// authority follows from the presence of a declaration or file.
///
/// # Errors
/// Refuses nonportable manifest paths, unavailable original governance or physical
/// observation, and a source change before publication.
pub fn observe_python_project_metadata(
    root: &Path,
    manifest_path: &str,
) -> Result<PythonProjectObservation, PythonProjectObservationError> {
    observe_project(root, manifest_path, false)
}

/// Observe named sibling lock files and static dependency-group inclusions.
/// Raw requirement strings are represented by exact UTF-8 digests. This does
/// not select a lock, validate specifiers or execute repository code.
/// # Errors
/// Refuses changes, unsupported paths and excessive lock inventories.
pub fn observe_python_project_inventory(
    root: &Path,
    manifest_path: &str,
) -> Result<PythonProjectObservation, PythonProjectObservationError> {
    observe_project(root, manifest_path, true)
}

fn named_lock(name: &str) -> bool {
    name.strip_prefix("pylock.")
        .and_then(|rest| rest.strip_suffix(".toml"))
        .is_some_and(|tag| !tag.is_empty() && !tag.contains(['.', '/']))
}

fn observe_project(
    root: &Path,
    manifest_path: &str,
    inventory: bool,
) -> Result<PythonProjectObservation, PythonProjectObservationError> {
    let manifest_directory = selected_directory(manifest_path)?;
    let source = NativeSource::capture(root, "Python")?;
    let bytes = source.view.bytes(manifest_path);
    let file = |name: &str| {
        let path = format!("{manifest_directory}{name}");
        source.view.bytes(&path).map(|bytes| MetadataFile {
            path,
            sha256: sha256(bytes),
        })
    };
    let mut locks: Vec<_> = [
        "Pipfile.lock",
        "pdm.lock",
        "poetry.lock",
        "pylock.toml",
        "uv.lock",
    ]
    .into_iter()
    .filter_map(file)
    .collect();
    if inventory {
        for (path, content) in &source.view {
            if path
                .strip_prefix(manifest_directory)
                .is_some_and(named_lock)
            {
                if locks.len() >= 128 || path.len() > MAX_SELECTED_PATH_BYTES {
                    return Err(PythonProjectObservationError::LockInventoryLimit);
                }
                locks.push(MetadataFile {
                    path: path.clone(),
                    sha256: sha256(content),
                });
            }
        }
        locks.sort_by(|a, b| a.path.cmp(&b.path));
    }
    let observation = PythonProjectObservation {
        schema: if inventory {
            "urn:fortress:derived:v2:python-project-metadata"
        } else {
            SCHEMA
        },
        schema_version: if inventory { 2 } else { 1 },
        scope: "STATIC_DECLARATIONS_ONLY",
        source_fingerprint: source.binding.source_fingerprint.clone(),
        source_view_digest: source.view.digest().to_owned(),
        source_manifest_digest: source.binding.source_manifest_digest.clone(),
        authority_digest: source.binding.authority_digest.clone(),
        manifest_path: manifest_path.to_owned(),
        manifest_sha256: bytes.map(sha256),
        metadata: inspect_pyproject(bytes),
        lock_files: locks,
        dependency_groups: inventory.then(|| inspect_groups(bytes)),
        environment_marker: file(".venv/pyvenv.cfg"),
        runtime_selection: "UNESTABLISHED",
    };
    source.revalidate()?;
    Ok(observation)
}

fn selected_directory(path: &str) -> Result<&str, PythonProjectObservationError> {
    path.strip_suffix(FILE_NAME)
        .filter(|directory| directory.is_empty() || directory.ends_with('/'))
        .filter(|_| path.len() <= MAX_SELECTED_PATH_BYTES && is_canonical_relative_path(path))
        .ok_or(PythonProjectObservationError::InvalidManifestPath)
}

/// Inspect Python src layout roles in one immutable physical manifest. Explicit
/// directories may lack markers. Automatic discovery selects observed manifests
/// only. The projection does not establish importability or build selection.
/// # Errors
/// Refuses empty selections, unsupported or conflicting scopes, shadowed
/// canonical Modules, and source drift during observation.
pub fn observe_python_layout(
    root: &Path,
    directories: Option<&[String]>,
) -> Result<serde_json::Value, String> {
    use crate::filing::{LayoutExtension, ObservedLayoutPath, inspect_layout_extensions};
    use crate::observation::{ObservationPolicy, observe_source_manifest};
    let capture =
        || observe_source_manifest(root, &ObservationPolicy::default()).map_err(|e| e.to_string());
    let observed = capture()?;
    let paths = observed
        .entries()
        .iter()
        .map(|entry| ObservedLayoutPath {
            path: entry.repository_relative_path(),
            limitation: entry.limitation_ref(),
        })
        .collect::<Vec<_>>();
    let scopes = if let Some(selected) = directories {
        selected.iter().map(String::as_str).collect::<Vec<_>>()
    } else {
        paths
            .iter()
            .filter(|p| p.limitation.is_none())
            .filter_map(|p| {
                if p.path == FILE_NAME {
                    Some(".")
                } else {
                    p.path.strip_suffix("/pyproject.toml")
                }
            })
            .take(17)
            .collect()
    };
    if !(1..=16).contains(&scopes.len()) {
        return Err("INVALID_LAYOUT_SELECTION_COUNT".into());
    }
    let profiles = scopes
        .into_iter()
        .map(LayoutExtension::python_src)
        .collect::<Result<Vec<_>, _>>()?;
    let report = inspect_layout_extensions(&paths, observed.entries_digest(), &profiles)?;
    if capture()?.entries_digest() != observed.entries_digest() {
        return Err("PYTHON_LAYOUT_SOURCE_CHANGED".into());
    }
    Ok(report)
}
