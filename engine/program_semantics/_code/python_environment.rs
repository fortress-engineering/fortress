//! Exact compile-only observation of a selected Python environment-read call.

use super::{
    CallReason, PythonCallOutcome, PythonFilesystemError, PythonFilesystemProfile,
    PythonFilesystemReason, PythonFilesystemRequest, canonical,
};
use crate::observation::SourceView;
use crate::program_semantics::python_scalar::{PythonScalarProducer, digest};
use crate::project::EvaluationKey;
use serde::{Deserialize, Serialize};
use serde_json::json;

const READY: &str = "fortress-host/python-environment-reads-ready/1";
const REQUEST: &str = "fortress:python:environment-reads-request:1";
const RESPONSE: &str = "fortress:python:environment-reads-response:1";
const WORKER: &str = "sha256:d37a3b97235f3daa9715ab00a69f75b3ebb15eb53c8ff26a2e86eb2598cfaee1";

/// Physical origin of the installed isolated interpreter's lookup definition.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct PythonInstalledEnvironmentDefinition {
    /// Exact context identity of all definition fields.
    pub context_ref: &'static str,
    /// Installed import origin kind.
    pub origin: &'static str,
    /// Runtime type of the verified installed mapping.
    pub receiver: &'static str,
    /// Installation-relative path of the independently pinned reference source.
    pub relative_source: &'static str,
    /// Original reference source bytes.
    pub source_ref: &'static str,
    /// Exact installed definition.
    pub symbol: &'static str,
    /// Native operating system and architecture.
    pub target: &'static str,
    /// Exact interpreter version.
    pub version: &'static str,
}

impl PythonInstalledEnvironmentDefinition {
    const fn pin(profile: PythonFilesystemProfile) -> Self {
        let (context_ref, relative_source, source_ref, target, version) = match profile {
            PythonFilesystemProfile::WindowsX64 => (
                "sha256:0dc92a843896bf79b19820ab06e5fedf3175f36da4e4a1c568d0a0402cd74a7c",
                "Lib/os.py",
                "sha256:c23fca3eb2b489a0cebd2e9ff65d8af8403c1b0d080da68b3afb2e9666e43394",
                "windows/amd64",
                "3.13.5",
            ),
            PythonFilesystemProfile::LinuxX64 => (
                "sha256:c8f59f0f0529200728d83b0b00d6ff4e4c63614ee1ca162e85e1cc145eb9d7c7",
                "lib/python3.12/os.py",
                "sha256:316d1b7307fd851bded3423c9d437e0a383c725d993f0fcff2e8b749fe560b62",
                "linux/amd64",
                "3.12.3",
            ),
        };
        Self {
            context_ref,
            origin: "FROZEN",
            receiver: "os._Environ",
            relative_source,
            source_ref,
            symbol: "os.getenv",
            target,
            version,
        }
    }
}

/// A distinct reason for absence of a direct environment callee.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PythonEnvironmentCalleeReason {
    /// Reflected, nested or dynamically selected callee.
    IndirectCallee,
}

/// Fixed reasons for unavailable or unresolved environment-read source shapes.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PythonEnvironmentReason {
    /// Environment-specific cause.
    Callee(PythonEnvironmentCalleeReason),
    /// Source-shape limitation common to the Python worker exchanges.
    Source(PythonFilesystemReason),
}

impl CallReason for PythonEnvironmentReason {
    fn is_unavailable(self) -> bool {
        match self {
            Self::Callee(_) => false,
            Self::Source(reason) => reason.is_unavailable(),
        }
    }

    fn is_applicable(self) -> bool {
        self != Self::Source(PythonFilesystemReason::IndirectReceiver)
    }
}

/// One source-side classification from the compile-only environment worker.
pub type PythonEnvironmentOutcome = PythonCallOutcome<PythonEnvironmentReason>;

/// The exact selected original source and trusted environment worker exchange.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub struct PythonEnvironmentRequest(PythonFilesystemRequest);

impl PythonEnvironmentRequest {
    /// Selects the immutable source, interpreter, worker and function for this edition.
    ///
    /// # Errors
    /// Refuses invalid exact inputs or a worker from another edition.
    pub fn bind(
        view: &SourceView,
        evaluation: &EvaluationKey,
        path: &str,
        function: &str,
        producer: &PythonScalarProducer,
        profile: PythonFilesystemProfile,
    ) -> Result<Self, PythonFilesystemError> {
        PythonFilesystemRequest::bind_for(
            view,
            evaluation,
            path,
            function,
            producer,
            profile,
            (REQUEST, WORKER),
        )
        .map(Self)
    }

    /// Exact source-byte identity selected by the request.
    #[must_use]
    pub fn source_ref(&self) -> &str {
        self.0.source_ref()
    }

    /// Exact byte-for-byte readiness frame expected before source is forwarded.
    ///
    /// # Errors
    /// Returns an error if canonical encoding fails.
    pub fn expected_ready(&self) -> Result<Vec<u8>, PythonFilesystemError> {
        let (_, profile, limits) = self.0.profile.readiness();
        let mut wire = canonical(&json!({
            "schema": READY,
            "status": "READY",
            "profile": profile,
            "limits": limits,
            "worker_ref": self.0.producer.worker,
            "bootstrap_ref": self.0.producer.bootstrap,
            "runtime_ref": self.0.producer.runtime,
            "stdlib_definition": PythonInstalledEnvironmentDefinition::pin(self.0.profile),
        }))?;
        wire.push(b'\n');
        Ok(wire)
    }

    /// Encodes the bounded request using only the still-current original view.
    ///
    /// # Errors
    /// Refuses stale input or serialization failure.
    pub fn worker_payload(
        &self,
        view: &SourceView,
        evaluation: &EvaluationKey,
    ) -> Result<Vec<u8>, PythonFilesystemError> {
        self.0.payload_for(view, evaluation, REQUEST)
    }

    /// Admits the exact readiness and correlated source observation.
    ///
    /// The installed definition is independent of the project import, which
    /// remains unestablished. No environment values enter the result.
    ///
    /// # Errors
    /// Refuses stale input, incompatible worker output or excess resources.
    pub fn admit(
        &self,
        view: &SourceView,
        evaluation: &EvaluationKey,
        observed_ready: &[u8],
        reply: &[u8],
    ) -> Result<PythonEnvironmentObservation, PythonFilesystemError> {
        let source = self.0.source_bytes(view, evaluation)?;
        if observed_ready != self.expected_ready()? {
            return Err(PythonFilesystemError::InvalidReady);
        }
        let installed_definition = PythonInstalledEnvironmentDefinition::pin(self.0.profile);
        let outcome = self.0.admit_reply(
            source,
            reply,
            RESPONSE,
            installed_definition.context_ref,
            Some(false),
        )?;
        Ok(PythonEnvironmentObservation {
            request: self.clone(),
            ready_ref: digest(observed_ready),
            response_ref: digest(reply),
            installed_definition,
            outcome,
            project_runtime_import_binding: "UNESTABLISHED",
            target_execution: "NOT_RUN",
            effect_projection: "NOT_PERFORMED",
            environment_values_read: false,
        })
    }
}

/// Exact source-side observation paired with the separate installed definition.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PythonEnvironmentObservation {
    request: PythonEnvironmentRequest,
    ready_ref: String,
    response_ref: String,
    installed_definition: PythonInstalledEnvironmentDefinition,
    outcome: PythonEnvironmentOutcome,
    project_runtime_import_binding: &'static str,
    target_execution: &'static str,
    effect_projection: &'static str,
    environment_values_read: bool,
}

impl PythonEnvironmentObservation {
    /// Source shape established by the bounded compile-only worker.
    #[must_use]
    pub const fn outcome(&self) -> &PythonEnvironmentOutcome {
        &self.outcome
    }

    /// Identity of the correlated source response.
    #[must_use]
    pub fn response_ref(&self) -> &str {
        &self.response_ref
    }

    /// Independently validated installed standard definition.
    #[must_use]
    pub const fn installed_definition(&self) -> PythonInstalledEnvironmentDefinition {
        self.installed_definition
    }
}
