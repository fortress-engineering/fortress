//! Explicit retained-evidence selection and out-of-candidate host admission.

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

pub(super) struct ApplicationInputArguments {
    pub(super) arguments: Vec<String>,
    selection: Option<PathBuf>,
    host_policy: Option<PathBuf>,
    pub(super) tests: Option<super::GoCertificationHost>,
}

pub(super) fn split(arguments: &[String]) -> Result<ApplicationInputArguments, String> {
    let mut result = ApplicationInputArguments {
        arguments: vec![],
        selection: None,
        host_policy: None,
        tests: None,
    };
    let (mut test_host, mut tool, mut digest, mut scratch) = (None, None, None, None);
    let mut index = 0;
    while index < arguments.len() {
        let slot = match arguments[index].as_str() {
            "--evidence-inputs" => Some(&mut result.selection),
            "--provider-policy" => Some(&mut result.host_policy),
            "--go-test-host" => Some(&mut test_host),
            "--go-tool" => Some(&mut tool),
            "--go-tool-sha" => Some(&mut digest),
            "--go-scratch" => Some(&mut scratch),
            _ => None,
        };
        if let Some(slot) = slot {
            if slot.is_some() {
                return Err("duplicate provider argument".into());
            }
            index += 1;
            let value = arguments
                .get(index)
                .filter(|v| !v.is_empty() && !v.starts_with('-'))
                .ok_or("provider argument needs a path")?;
            *slot = Some(PathBuf::from(value));
        } else {
            result.arguments.push(arguments[index].clone());
        }
        index += 1;
    }
    if result.host_policy.is_some() && result.selection.is_none() {
        return Err("host policy requires explicit evidence selection".into());
    }
    result.tests = super::certification_host(
        test_host,
        None,
        tool,
        digest.map(|value| value.to_string_lossy().into_owned()),
        scratch,
    )
    .map_err(
        |()| "Go Test discovery requires a registration, tool, digest and scratch directory",
    )?;
    Ok(result)
}

pub(super) fn split_static(arguments: &[String]) -> Result<ApplicationInputArguments, String> {
    let inputs = split(arguments)?;
    if inputs.selection.is_some() || inputs.host_policy.is_some() {
        return Err("static comparison does not accept execution evidence".into());
    }
    Ok(inputs)
}

pub(super) fn load_selection(
    root: &Path,
    selection_path: Option<&Path>,
    policy_path: Option<&Path>,
) -> Result<
    (
        Option<fortress_core::provider_inputs::EvidenceInputSet>,
        fortress_core::provider::ProviderAcceptancePolicy,
    ),
    String,
> {
    if policy_path.is_some() && selection_path.is_none() {
        return Err("host policy requires explicit evidence selection".into());
    }
    let selection = selection_path
        .map(|path| {
            let json = read_bounded(path, 32 * 1024 * 1024)?;
            fortress_core::provider_inputs::EvidenceInputSet::from_json_str(&json)
                .map_err(|e| e.to_string())
        })
        .transpose()?;
    let policy = if let Some(path) = policy_path {
        let subject = std::fs::canonicalize(root).map_err(|e| e.to_string())?;
        let authority = std::fs::canonicalize(path).map_err(|e| e.to_string())?;
        if authority.starts_with(&subject) {
            return Err("provider policy must be an explicit host file outside the physical candidate repository".into());
        }
        fortress_core::provider::ProviderAcceptancePolicy::from_explicit_host_json(&read_bounded(
            &authority,
            1024 * 1024,
        )?)
        .map_err(|e| e.to_string())?
    } else {
        fortress_core::provider::ProviderAcceptancePolicy::default()
    };
    Ok((selection, policy))
}

pub(super) fn capture(
    root: &Path,
    inputs: &ApplicationInputArguments,
    go_host: Option<&Path>,
) -> Result<fortress_core::audit::StateView, String> {
    let (selection, mut policy) = load_selection(
        root,
        inputs.selection.as_deref(),
        inputs.host_policy.as_deref(),
    )?;
    if let Some(host) = &inputs.tests {
        let analysis =
            go_host.ok_or("Go Test discovery requires --go-host for workspace analysis")?;
        return super::projection_command::static_workspace(
            root,
            analysis,
            host,
            |root, ccg, toolchain, observed, workspace, launch, version| {
                fortress_core::audit::compile_state_view_with_workspace_tests(
                    root,
                    ccg,
                    toolchain,
                    observed,
                    workspace,
                    launch,
                    version,
                    selection.as_ref().map(|inputs| (inputs, &mut policy)),
                )
            },
        );
    }
    if let Some(host) = go_host {
        return super::go_observation_command::collect_workspace_projection(
            root,
            host,
            |root, selected, context, pin, launch, version| {
                fortress_core::audit::compile_state_view_with_go_workspace_version(
                    root,
                    selected,
                    context,
                    pin,
                    launch,
                    version,
                    selection.as_ref().map(|inputs| (inputs, &mut policy)),
                )
            },
        );
    }
    match selection {
        Some(inputs) => fortress_core::audit::compile_repository_state_view_with_evidence(
            root,
            &inputs,
            &mut policy,
        ),
        None => fortress_core::audit::compile_repository_state_view(root),
    }
    .map_err(|e| e.to_string())
}

fn read_bounded(path: &Path, limit: u64) -> Result<String, String> {
    let file = File::open(path).map_err(|e| e.to_string())?;
    if !file.metadata().map_err(|e| e.to_string())?.is_file() {
        return Err("provider input must be a regular file".into());
    }
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > limit {
        return Err("provider input exceeds resource bound".into());
    }
    String::from_utf8(bytes).map_err(|e| e.to_string())
}
