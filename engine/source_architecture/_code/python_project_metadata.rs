//! Static declarations from a bounded, exact pyproject.toml.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use sha2::{Digest, Sha256};
use toml::{Table, Value};

const MAX_METADATA_BYTES: usize = 128 << 10;
const MAX_DECLARATION_BYTES: usize = 2048;
const MAX_DYNAMIC_FIELDS: usize = 64;

#[derive(Serialize)]
#[serde(tag = "status", rename_all = "SCREAMING_SNAKE_CASE")]
pub(crate) enum PythonProjectMetadata {
    Missing,
    Unavailable {
        reason: &'static str,
    },
    Invalid {
        reason: &'static str,
    },
    Declared {
        project: Option<PythonProjectFields>,
        build_system: Option<PythonBuildFields>,
    },
}

#[derive(Serialize)]
pub(crate) struct PythonProjectFields {
    name: String,
    version: Option<String>,
    requires_python: Option<String>,
    dynamic: BTreeSet<String>,
}

#[derive(Serialize)]
pub(crate) struct PythonBuildFields {
    backend: Option<String>,
    backend_path_declared: bool,
}

pub(crate) fn inspect_pyproject(bytes: Option<&[u8]>) -> PythonProjectMetadata {
    let Some(bytes) = bytes else {
        return PythonProjectMetadata::Missing;
    };
    if bytes.len() > MAX_METADATA_BYTES {
        return PythonProjectMetadata::Unavailable {
            reason: "RESOURCE_LIMIT",
        };
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return PythonProjectMetadata::Invalid {
            reason: "INVALID_UTF8",
        };
    };
    let Ok(document) = toml::from_str::<Table>(text) else {
        return PythonProjectMetadata::Invalid {
            reason: "INVALID_TOML",
        };
    };
    let Ok(project) = selected_table(&document, "project")
        .and_then(|table| table.map(inspect_project).transpose())
    else {
        return PythonProjectMetadata::Invalid {
            reason: "INVALID_SELECTED_PROJECT_DECLARATIONS",
        };
    };
    let Ok(build_system) = selected_table(&document, "build-system")
        .and_then(|table| table.map(inspect_build_system).transpose())
    else {
        return PythonProjectMetadata::Invalid {
            reason: "INVALID_SELECTED_BUILD_DECLARATIONS",
        };
    };
    PythonProjectMetadata::Declared {
        project,
        build_system,
    }
}

fn selected_table<'a>(document: &'a Table, name: &str) -> Result<Option<&'a Table>, ()> {
    document
        .get(name)
        .map(|value| value.as_table().ok_or(()))
        .transpose()
}

fn inspect_project(project: &Table) -> Result<PythonProjectFields, ()> {
    let name = selected_string(project, "name")?.ok_or(())?;
    // Validate the distribution name before any normalization. Observations
    // preserve the author's spelling, including repeated separators.
    validate_name(&name)?;
    let version = selected_string(project, "version")?;
    let requires_python = selected_string(project, "requires-python")?;
    let mut dynamic = BTreeSet::new();
    if let Some(value) = project.get("dynamic") {
        let fields = value.as_array().ok_or(())?;
        if fields.len() > MAX_DYNAMIC_FIELDS {
            return Err(());
        }
        for field in fields {
            let field = bounded_string(field)?;
            if field == "name" || project.contains_key(field) || !dynamic.insert(field.to_owned()) {
                return Err(());
            }
        }
    }
    if version.is_none() && !dynamic.contains("version") {
        return Err(());
    }
    Ok(PythonProjectFields {
        name,
        version,
        requires_python,
        dynamic,
    })
}

fn inspect_build_system(build: &Table) -> Result<PythonBuildFields, ()> {
    let requires = build.get("requires").and_then(Value::as_array).ok_or(())?;
    if !requires.iter().all(Value::is_str) {
        return Err(());
    }
    let backend = selected_string(build, "build-backend")?;
    let backend_path_declared = build
        .get("backend-path")
        .map(|value| {
            value
                .as_array()
                .filter(|paths| paths.iter().all(Value::is_str))
                .ok_or(())
        })
        .transpose()?
        .is_some();
    Ok(PythonBuildFields {
        backend,
        backend_path_declared,
    })
}

fn selected_string(table: &Table, field: &str) -> Result<Option<String>, ()> {
    table
        .get(field)
        .map(|value| bounded_string(value).map(str::to_owned))
        .transpose()
}

fn bounded_string(value: &Value) -> Result<&str, ()> {
    value
        .as_str()
        .filter(|text| {
            !text.is_empty()
                && text.len() <= MAX_DECLARATION_BYTES
                && !text.chars().any(char::is_control)
        })
        .ok_or(())
}

fn validate_name(name: &str) -> Result<(), ()> {
    let bytes = name.as_bytes();
    if !bytes.first().is_some_and(u8::is_ascii_alphanumeric)
        || !bytes.last().is_some_and(u8::is_ascii_alphanumeric)
        || !bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(());
    }
    Ok(())
}

/// Static graph only. Specifier syntax, availability and environment selection
/// require independent authority. Never echo potentially private requirement URLs.
#[derive(Serialize)]
#[serde(tag = "status", rename_all = "SCREAMING_SNAKE_CASE")]
pub(crate) enum DependencyGroups {
    Missing,
    Unavailable {
        reason: &'static str,
    },
    Invalid {
        reason: &'static str,
    },
    Declared {
        groups: BTreeMap<String, Group>,
        specifier_validation: &'static str,
    },
}

#[derive(Serialize)]
pub(crate) struct Group {
    name: String,
    entries: Vec<GroupEntry>,
    expanded_requirement_digests: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum GroupEntry {
    RequirementDigest(String),
    IncludeGroup(String),
}

fn normalized_name(name: &str) -> Result<String, &'static str> {
    validate_name(name).map_err(|()| "INVALID_GROUP_NAME")?;
    let mut normalized = String::with_capacity(name.len());
    for byte in name.bytes() {
        if byte.is_ascii_alphanumeric() {
            normalized.push(char::from(byte.to_ascii_lowercase()));
        } else if !normalized.ends_with('-') {
            normalized.push('-');
        }
    }
    Ok(normalized)
}

fn group_entry(value: &Value) -> Result<GroupEntry, &'static str> {
    if let Some(spec) = value.as_str() {
        if spec.trim().is_empty() || spec.chars().any(char::is_control) {
            return Err("INVALID_GROUP_ENTRY");
        }
        return Ok(GroupEntry::RequirementDigest(format!(
            "sha256:{:x}",
            Sha256::digest(spec.as_bytes())
        )));
    }
    let table = value
        .as_table()
        .filter(|t| t.len() == 1)
        .ok_or("INVALID_GROUP_ENTRY")?;
    let name = table
        .get("include-group")
        .and_then(Value::as_str)
        .ok_or("INVALID_GROUP_ENTRY")?;
    Ok(GroupEntry::IncludeGroup(normalized_name(name)?))
}

fn collect_groups(table: &Table) -> Result<BTreeMap<String, Group>, &'static str> {
    if table.len() > 128 {
        return Err("RESOURCE_LIMIT");
    }
    let mut groups = BTreeMap::new();
    let mut remaining = 4096usize;
    for (name, items) in table {
        let key = normalized_name(name)?;
        let items = items.as_array().ok_or("INVALID_GROUP_LIST")?;
        remaining = remaining.checked_sub(items.len()).ok_or("RESOURCE_LIMIT")?;
        let entries = items
            .iter()
            .map(group_entry)
            .collect::<Result<Vec<_>, _>>()?;
        let group = Group {
            name: name.clone(),
            entries,
            expanded_requirement_digests: Vec::new(),
        };
        if groups.insert(key, group).is_some() {
            return Err("DUPLICATE_NORMALIZED_GROUP");
        }
    }
    expand_groups(&mut groups)?;
    Ok(groups)
}

/// Resolve each node once. The global bound covers repeated inclusions and
/// empty groups cannot trigger recursive or exponential traversal.
fn expand_groups(groups: &mut BTreeMap<String, Group>) -> Result<(), &'static str> {
    let mut pending = groups.keys().cloned().collect::<BTreeSet<_>>();
    let mut remaining = 4096usize;
    while !pending.is_empty() {
        let mut ready = Vec::new();
        for key in &pending {
            let mut blocked = false;
            for item in &groups[key].entries {
                if let GroupEntry::IncludeGroup(child) = item {
                    if !groups.contains_key(child) {
                        return Err("UNKNOWN_INCLUDED_GROUP");
                    }
                    blocked |= pending.contains(child);
                }
            }
            if !blocked {
                ready.push(key.clone());
            }
        }
        if ready.is_empty() {
            return Err("CYCLIC_GROUP_INCLUSION");
        }
        for key in ready {
            let mut expanded = Vec::new();
            for item in &groups[&key].entries {
                let digests = match item {
                    GroupEntry::RequirementDigest(value) => std::slice::from_ref(value),
                    GroupEntry::IncludeGroup(child) => {
                        groups[child].expanded_requirement_digests.as_slice()
                    }
                };
                remaining = remaining
                    .checked_sub(digests.len())
                    .ok_or("RESOURCE_LIMIT")?;
                expanded.extend_from_slice(digests);
            }
            groups
                .get_mut(&key)
                .ok_or("UNKNOWN_INCLUDED_GROUP")?
                .expanded_requirement_digests = expanded;
            pending.remove(&key);
        }
    }
    Ok(())
}

pub(crate) fn inspect_groups(bytes: Option<&[u8]>) -> DependencyGroups {
    let Some(bytes) = bytes else {
        return DependencyGroups::Missing;
    };
    if bytes.len() > MAX_METADATA_BYTES {
        return DependencyGroups::Unavailable {
            reason: "RESOURCE_LIMIT",
        };
    }
    let Some(document) = std::str::from_utf8(bytes)
        .ok()
        .and_then(|s| toml::from_str::<Table>(s).ok())
    else {
        return DependencyGroups::Invalid {
            reason: "INVALID_MANIFEST",
        };
    };
    let Some(value) = document.get("dependency-groups") else {
        return DependencyGroups::Missing;
    };
    match value
        .as_table()
        .ok_or("INVALID_GROUP_TABLE")
        .and_then(collect_groups)
    {
        Ok(groups) => DependencyGroups::Declared {
            groups,
            specifier_validation: "UNESTABLISHED",
        },
        Err("RESOURCE_LIMIT") => DependencyGroups::Unavailable {
            reason: "RESOURCE_LIMIT",
        },
        Err(reason) => DependencyGroups::Invalid { reason },
    }
}
