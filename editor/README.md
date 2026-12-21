# Editor

## Purpose

Fortress brings repository evidence and explicitly proposed changes into VS Code's keyboard-accessible developer workflow.

## Responsibility

This Module owns the local desktop client and its installation manifest. It negotiates the installed Fortress service, tracks independent workspace observations, and presents original semantic and governance records through native editor surfaces.

## Scope

### Includes

Saved-source status, doctor, Problems diagnostics, directed Module inspection, paged evidence explanations, schema guidance, unsaved buffer previews, and explicit comparisons.

### Excludes

Remote or virtual repositories, external editor ecosystems, project task execution, certification issuance, authority application, and grant validation.

## Rationale

Product code and verification have separate ownership.

Transport fixtures isolate operational failures. The extension host tests exercise the installed executable and the same canonical contracts.

## Semantics

For repositories with a root `go.work`, set `fortress.goHost` in local User Settings to the absolute path of a pinned Go workspace registration. Keep both registration and worker outside every open folder. Explicit rechecks and buffer previews use this selection. Refresh and inspection only read saved evidence.

Run `python -B editor/_code/build.py <new-external-directory> --install-tools --vsix` with Python 3.11+, Node 22+, and npm. The staged output stays outside the repository. Install the VSIX with `code --install-extension <path-to-fortress-development.vsix>`. Set `fortress.executable` in local User Settings to the absolute path of an installed Fortress binary outside all opened repository folders.

The initial qualified editor is VS Code Desktop 1.147.0 on Windows x64 and Linux x64. The desktop harness exercised Windows 11 and Ubuntu. The manifest declares VS Code API 1.100 as the minimum API version needed to load the adapter.

Open a trusted local repository, then run **Fortress: Refresh Saved-Source Status**. Choose a folder in a multi-root window. Use **Doctor** to inspect missing inputs and **Browse Findings** to choose a governing Module, explanation, or verified source position. Problems links are backed by the observed source file digest. Use the **Fortress: Explain finding** code action from a diagnostic. **Inspect Architecture and Policy** shows exact Module identities, outgoing routes, incoming dependents, and recorded relationships.

Use **Recheck Saved Source** for explicit static evaluation without full certification. **Preview Policy and Schema Guidance** uses the installed authoring facade. **Preview Unsaved Buffer** converts one supported UTF-8 buffer into an exact replace operation and invokes OVERLAY with an owned temporary request file. Save edits through the editor independently, then recheck. **Compare Saved States** uses explicit saved observations or existing complete comparison inputs. Close inspection to release its process and retained temporary inputs.

The adapter owns platform declarations and uses npm's reproducible lock format.

The manifest declares the local desktop extension, executable setting, commands and Workspace Trust boundary. TypeScript builds into the external staging directory.

## Constraints

Stdio negotiation starts with protocol v1 and selects the highest mutually advertised edition through v5. Separate capabilities control optional features. Queries pin state and context; continuations are opaque and tied to the service incarnation. Paging shows every recorded row within user-selected pages. Diagnostic publication has a separate visible 500-row limit. Native views render bounded plain text. Source and evidence strings receive display-only escaping for control characters, theme icons and links. Requests retain the original canonical identities.

Filesystem and branch notifications invalidate loaded state and clear diagnostics. Refresh reobserves source bytes. Unsupported, stale, ambiguous, missing and incomplete evidence stays visible. Unspecified column units yield a precise range only where UTF-8, Unicode scalar and UTF-16 interpretations agree. Older installed services may lack optional inventories. A cancelled or failed preview conveys no permission or actual-state verdict. If startup fails, inspect the local Fortress Output channel, verify the absolute executable and Workspace Trust settings, then refresh.

Fortress inventories the adapter's TypeScript files with `LANGUAGE_UNKNOWN` in the Source Artifact Model. The locked TypeScript compiler and the desktop harness qualify the adapter within their own coverage.

The staged manifest and lockfile must agree exactly. Dependencies are restored with lifecycle scripts disabled. JavaScript uses LF line endings, and the development VSIX uses vendor-generated contents in a deterministically ordered archive with fixed entry metadata.

Change the lock only with the precise dependency inputs. Extension package output is disposable outside governed source.

The extension starts the explicitly configured User Settings executable only in a trusted local workspace. It passes fixed argument lists without a shell. Opening a folder alone starts no Fortress process. Retained observations, current saved source, and unsaved candidates have separate identities. Findings without exact, defensible positions remain browsable as records. Editor actions prepare and display proposals without writing repository files or accepting authority.

For local development installation and the diagnose, preview, and recheck workflow, see [Code documentation](#semantics).
