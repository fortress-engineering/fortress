//! Core standard and project-model foundations for Fortress.
//!
//! This crate owns provider-independent model logic. It must not depend on CLI
//! presentation, GitHub, a shell, an IDE, a CI provider, or a package ecosystem.

#![forbid(unsafe_code)]
#![deny(missing_docs, rustdoc::broken_intra_doc_links, warnings)]

#[path = "../snapshot_governance/_code/admission_load.rs"]
pub mod admission_load;
#[path = "../affected_analysis/_code/affected.rs"]
pub mod affected_analysis;
#[path = "../certification/_code/application.rs"]
pub mod application;
#[path = "../architecture_evaluation/_code/architecture.rs"]
pub mod architecture;
#[path = "../architecture_evaluation/_code/diagnostics.rs"]
pub mod architecture_diagnostics;
#[path = "../architecture_evaluation/_code/realization.rs"]
pub mod architecture_realization;
#[path = "../certification/_code/assessment.rs"]
pub mod assessment;
#[path = "../snapshot_governance/_code/audit.rs"]
pub mod audit;
#[path = "../behavioral_realization/_code/realization.rs"]
pub mod behavioral_realization;
#[path = "../behavioral_semantics/_code/behavior.rs"]
pub mod behavioral_semantics;
#[path = "../snapshot_governance/_code/bootstrap.rs"]
pub mod bootstrap;
#[path = "../certification/_code/bundle.rs"]
pub mod bundle;
#[path = "../snapshot_governance/_code/candidate.rs"]
pub mod candidate;
#[path = "../certification/_code/certification.rs"]
pub mod certification;
#[path = "../snapshot_governance/_code/contract.rs"]
pub mod contract;
#[path = "../contract_coherency/_code/contract.rs"]
pub mod contract_coherency;
#[path = "../project_model/_code/control_layout.rs"]
pub mod control_layout;
#[path = "../certification/_code/control_manifest.rs"]
pub mod control_manifest;
#[path = "../certification/_code/declaration.rs"]
pub mod declaration;
#[path = "../snapshot_governance/_code/documentation.rs"]
pub mod documentation;
#[path = "../environmental_semantics/_code/environmental.rs"]
pub mod environmental_semantics;
#[path = "../snapshot_governance/_code/evaluation.rs"]
pub mod evaluation;
#[path = "../project_model/_code/filing.rs"]
pub mod filing;
#[path = "../finding_model/_code/finding.rs"]
pub mod finding;
#[path = "../finding_model/_code/governance.rs"]
pub mod finding_governance;
#[path = "../snapshot_governance/_code/go_observation.rs"]
pub mod go_observation;
/// Exact read-only Go workspace source inspection.
#[path = "../snapshot_governance/_code/go_workspace_observation.rs"]
pub mod go_workspace_observation;
#[path = "../snapshot_governance/_code/heavy_admission.rs"]
pub mod heavy_admission;
#[path = "../standard_registry/_code/identity.rs"]
pub mod identity;
#[path = "../snapshot_governance/_code/identity_migration.rs"]
pub mod identity_migration;
#[path = "../implementation_observation/_code/observation.rs"]
pub mod implementation_observation;
#[path = "../information_flow/_code/information_flow.rs"]
pub mod information_flow;
#[path = "../snapshot_governance/_code/lifecycle_load.rs"]
pub mod lifecycle_load;
#[path = "../snapshot_governance/_code/migration_adapter.rs"]
pub mod migration_adapter;
#[path = "../migration_governance/_code/plan.rs"]
pub mod migration_governance;
#[path = "../project_model/_code/module_index.rs"]
pub mod module_index;
#[cfg(test)]
#[path = "../program_semantics/testing/_code/native_callable_binding.rs"]
mod native_callable_binding_tests;
#[cfg(test)]
#[path = "../semantic_analysis/testing/_code/native_integer_operations.rs"]
mod native_integer_operations_tests;
#[path = "../snapshot_governance/_code/native_observation.rs"]
mod native_observation;
#[path = "../snapshot_governance/_code/native_regions.rs"]
pub mod native_regions;
#[path = "../snapshot_governance/_code/native_return_observation.rs"]
pub mod native_return_observation;
#[path = "../repository_observation/_code/observation.rs"]
pub mod observation;
#[path = "../snapshot_governance/_code/ownership.rs"]
pub mod ownership;
#[path = "../snapshot_governance/_code/placement.rs"]
pub mod placement;
#[path = "../certification/_code/portable.rs"]
pub mod portable;
#[path = "../snapshot_governance/_code/portable_load.rs"]
pub mod portable_load;
#[path = "../standard_registry/_code/profile.rs"]
pub mod profile;
#[path = "../program_semantics/_code/program.rs"]
pub mod program_semantics;
#[path = "../project_model/_code/project.rs"]
pub mod project;
#[path = "../finding_model/_code/proof.rs"]
pub mod proof;
#[path = "../snapshot_governance/_code/python_observation.rs"]
pub mod python_observation;
/// Exact-source inspection of static Python project declarations.
#[path = "../snapshot_governance/_code/python_project_observation.rs"]
pub mod python_project_observation;
#[path = "../reference_resolution/_code/reference.rs"]
pub mod reference_resolution;
#[path = "../snapshot_governance/_code/resident_worker.rs"]
mod resident_worker;
#[path = "../snapshot_governance/_code/runtime_storage.rs"]
pub mod runtime_storage;
#[path = "../snapshot_governance/_code/rust_test_analyzer.rs"]
pub mod rust_test_analyzer;
#[path = "../semantic_analysis/_code/semantic.rs"]
pub mod semantic_analysis;
#[path = "../architecture_evaluation/_code/semantic_conformance.rs"]
pub mod semantic_conformance;
#[path = "../snapshot_governance/_code/session.rs"]
pub mod session;
#[path = "../snapshot_governance/_code/snapshot.rs"]
pub mod snapshot;
#[path = "../source_architecture/_code/source.rs"]
pub mod source_architecture;
#[path = "../standard_registry/_code/standard.rs"]
pub mod standard;
#[path = "../state_effect_analysis/_code/state_effect.rs"]
pub mod state_effect_analysis;
#[path = "../snapshot_governance/_code/testing_boundary.rs"]
pub mod testing_boundary;
#[path = "../snapshot_governance/_code/traceability.rs"]
pub mod traceability;
#[path = "../snapshot_governance/_code/upgrade_load.rs"]
pub mod upgrade_load;
#[path = "../standard_registry/_code/wire.rs"]
pub mod wire;

#[path = "../certification/_code/provider.rs"]
pub mod provider;

#[path = "../certification/_code/provider_inputs.rs"]
pub mod provider_inputs;

#[path = "../snapshot_governance/_code/query.rs"]
pub mod query;

#[path = "../snapshot_governance/_code/evidence_ingest.rs"]
pub mod evidence_ingest;

#[path = "../standard_registry/_code/qualification.rs"]
pub mod qualification;

#[path = "../state_governance/_code/transition.rs"]
pub mod state_governance;
#[path = "../certification/_code/state_view.rs"]
pub mod state_view;

#[path = "../snapshot_governance/_code/transition_load.rs"]
pub mod transition_load;

#[path = "../snapshot_governance/_code/authority_load.rs"]
pub mod authority_load;
#[path = "../project_model/_code/authority_roles.rs"]
pub mod authority_roles;
#[path = "../development_governance/_code/authority.rs"]
pub mod development_governance;
