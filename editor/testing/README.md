# Editor Testing

## Purpose

Validate the adapter's protocol and normal desktop workflow.

## Responsibility

Exercise independent operational fixtures and actual Fortress read-only queries in isolated editor workspaces.

## Scope

### Includes

Transport, source consistency, diagnostics, exact identities, and proposal-only inspection controls.

### Excludes

Engine semantic evaluation authority, distribution and external authorization.

## Semantics

Build the local VSIX with `python -B editor/_code/build.py <stage> --install-tools --vsix`. Run `node --test <stage>/out/testing/_code/client.js` for the client boundaries. Run `python -B editor/testing/_code/host_runner.py --editor <desktop-executable> --fortress <installed-cli> --stage <stage> --results <new-external-directory>` for the full desktop workflow. On a headless Linux test machine, pass `--xvfb` with Xvfb and xauth available.

## Constraints

The tests own their isolated process and fixture state.

Invalid or interrupted requests must reject without making successful results visible.

Fixture inputs are disposable, and visible results retain the original protocol meaning and limitations.
