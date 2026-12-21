# Fortress

## Purpose

Fortress helps engineers determine whether a repository fulfills its declared architectural intent and which conclusions the available evidence supports.

## Responsibility

The root Module defines the project identity, selects the governing Standard and coordinates the repository audit. It brings together declared obligations, observed implementation behavior and independently replayable evidence for one exact source state.

## Scope

### Includes

The recursive Module hierarchy, workspace and toolchain policy, whole-repository audit, and the lifecycle of local assessment evidence. Use the [Module catalog](_docs/mods.md) to find the owner of a narrower responsibility. The [Data](_docs/data.md) and [Info](_docs/info.md) inventories distinguish authored inputs from produced outputs.

### Excludes

Fortress does not take ownership of the build system, package manager, source host, CI service, deployment, release management, signing infrastructure or project planning. A local assessment cannot confer external authorization, publisher identity or a stable release claim.

## Rationale

An observation can show what an implementation does. It cannot independently establish what the developer intended. Module contracts carry machine-checkable intent, including file responsibilities. A developer explains why the Module exists, its scope and any reasoning that would be lost by inspecting the implementation alone. Fortress generates the companion Markdown from these inputs. Ordinary implementation changes should leave that explanation stable. The directory identifies the purpose of each companion, so its filename names only the subject. Repeat context only when it prevents a real ambiguity.

Each owner declares the purpose of its flat engineering inputs once in the contract. The collection covers supporting schemas, build settings, fixtures or resources. Fortress checks structural syntax and the responsible consumer checks domain meaning. A collection of supporting files alone cannot make a terminal Module substantive. Publications retain the document role and its separate link and content checks.

The reference oracle and qualification binary belong to Testing. Production code cannot import its expected answers. This separation lets independent checks detect disagreement between the evaluator and its specification.

## Semantics

The contract graph describes declared architecture. Intended behavior, executable semantics, realized behavior and behavior verified by evidence answer different questions. An unsupported observation remains visible even if structural validation succeeds. A certificate applies only to its selected profile, obligations and exact source fingerprint.

**Maintaining documentation**

Run `fortress docs check` to detect drift and `fortress docs preview` to inspect proposed companion content. For journaled application, save `fortress docs preview --format json` outside the repository, inspect the plan, then use `fortress docs sync --plan PATH`. Use `fortress docs recover` with the same plan and transaction identifier after interruption. Synchronization cannot change a README or grant permission to edit a contract. With candidate storage enabled, the MCP tool `fortress_docs` accepts check, preview and sync. Its sync response provides a plan for review when changes are needed. The operator or a trusted mediator controls application.

Compare with a previous checkout using `fortress docs review --from ORIGINAL`. Read the affected explanations, revise any misleading prose, and confirm accurate text with `--confirm` and the current review reference. Confirmation records the caller’s judgment. Independent accuracy remains unverified.

For a historical conversion, prepare developer-reviewed contracts and READMEs in a separate tree. `fortress docs migrate --from ORIGINAL --root REVIEWED` exposes the original text. Review every disposition before passing the exact reference with `--confirm`. The resulting operations enter ordinary migration review, including protected authority checks. Historical records retain their original interpretation.

**Reproducible assessment**

Use `_data/Cargo.toml` and `_data/cargo_config.toml` with `CARGO_RESOLVER_LOCKFILE_PATH` set to the absolute `_info/Cargo.lock` path and `CARGO_TARGET_DIR` outside the repository. Cargo produces the lock from the declared dependency constraints. Development and test optimization for the core, syntax parsing, hashing and JSON processing keeps debug assertions and overflow checks active. A profile change invalidates dependent binaries and qualification evidence.

Run `python engine/snapshot_governance/_code/quality_certificate.py issue . --go-command-host REGISTRATION` through the storage supervisor. Producers stage assessment artifacts under a lease. Certification validates their schemas before publication. Snapshot Governance publishes an immutable generation and updates `__fortress/evidence/current.json` last. Verification follows that selection exactly. The source fingerprint includes contracts, governance, documentation, workspace inputs and the lock, and excludes the generated evidence subtree to avoid self-reference.

## Constraints

A missing, stale, invalid or ambiguous selection cannot be replaced by a different passing generation. Large reproducible projections may be materialized in an external cache keyed by source identity. `artifact-status` distinguishes `CURRENT`, `MISSING`, `STALE` and `INVALID`. Digest checks detect alteration but do not authenticate the issuer. Local understanding and verification require no hosted identity.

Development integrates on `dev`. The owner controls `main` and release decisions. Follow the [contribution policy](CONTRIBUTING.md) and [repository governance](GOVERNANCE.md).
