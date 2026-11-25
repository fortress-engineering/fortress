//! Explicitly hosted, read-only Python scalar observations.

use std::ffi::OsStr;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use fortress_core::audit::NativeProgramCapture;
use fortress_core::candidate::{
    CandidateWorkspace, HypotheticalNativeBodyInspection, NativeCandidateSelection,
};
use fortress_core::migration_governance::MigrationError;
use fortress_core::portable::{canonical, digest};
use fortress_core::python_observation::{
    ActualPythonScalarObservation, NativeBodyOutcome, PYTHON_LEXICAL_WORKER, PYTHON_SCALAR_WORKER,
    PythonCallableSelection, PythonObservationError, PythonScalarError, PythonScalarProducer,
    PythonScalarSubject, observe_python_authored_call_return,
    observe_python_authored_native_return, observe_python_candidate_call_module_boundaries,
    observe_python_candidate_call_return, observe_python_candidate_integer_domain,
    observe_python_candidate_sensitivity, observe_python_integer_scalar,
    observe_python_native_call_module_boundaries, observe_python_native_call_return,
    observe_python_native_call_sensitivity, observe_python_native_call_topology,
    observe_python_scalar, observe_python_scalar_flow, observe_python_scalar_sensitivity,
};
use fortress_core::semantic_analysis::NativeScalarOutputBound;
use fortress_core::wire::{
    JsonAdmissionLimits, admit_json, parse_strict_json_bytes, readable_text,
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::candidate_command::NativeCandidateMode;
use super::python_observe_command::{
    Grammar, load_import_scope, resource_profile, verify_import_scope,
};
use super::verifier_process::{require_external_asset, run_pinned_input_after_ready};

const USAGE: &str = concat!(
    "fortress source-artifacts --observe-python-scalar project host-registration [--integer-domains|--flow|--return-sensitivity|--call-return|--call-topology|--call-sensitivity|--call-module-boundaries]",
    "\n       fortress source-artifacts --observe-python-scalar project host-registration --contract module root-scope root-scope-sha256",
    "\n       fortress source-artifacts --observe-python-scalar project host-registration --contract-call-return module root-scope root-scope-sha256",
);
const REGISTRATION_SCHEMA: &str = "urn:fortress:host:v1:python-scalar-registration";
const OBSERVATION_SCHEMA: &str = "urn:fortress:derived:v1:python-scalar-observation";
const INTEGER_OBSERVATION_SCHEMA: &str = "urn:fortress:derived:v2:python-scalar-observation";
const READY_SCHEMA: &str = "fortress-host/python-scalar-ready/1";
const INTEGER_READY_SCHEMA: &str = "fortress-host/python-scalar-integer-ready/2";
const CALL_READY_SCHEMA: &str = "fortress-host/python-lexical-call-ready/1";
const ABRUPT_READY_SCHEMA: &str = "fortress-host/python-abrupt-control-ready/1";
const BOOTSTRAP_NAME: &str = "python_lexical_worker.py";
const WORKER_NAME: &str = "python_scalar_worker.py";
// Retain existing exact local registrations through a compatible scalar wire edition.
const LEXICAL_CALL_WORKER_REF: &str =
    "sha256:f581a2047e320eea9abdd0b19ea26f1c49ab051c747ebd330ecae0979c93796c";
const ORDERED_BOOLEAN_WORKER_REF: &str =
    "sha256:7182cb5d525b9a54b255388d33c008f34aa2811f59b56fae56459b4c812989ea";
const MODULE_DECLARATION_WORKER_REF: &str =
    "sha256:e45d99c4572862455562ab23a8124272a4e10793c52cdcb877cd1dec56e1f39c";
const TRANSITIVE_LEXICAL_WORKER_REF: &str =
    "sha256:9fa9ae808af84429efa9238ec269256b70fb5aeea67a4d0f69b017281df75fe3";
const INTEGER_SCALAR_WORKER_REF: &str =
    "sha256:ed0b582b20ccb15df5a66e2e234bb1c081ab2f38413eb8b4f8c7885e2ffb2340";
const PREVIOUS_WORKERS: &[(usize, &str)] = &[
    (26_431, INTEGER_SCALAR_WORKER_REF),
    (
        16_457,
        "sha256:7df54ae0f4affba51191d62fbe4b12bc484ba0f7b15594222652a0a2ce2abc0f",
    ),
    (
        17_395,
        "sha256:ab3e9ec2a698430491b01619f350ebe3f1c4438200166fac3632ff371ab58288",
    ),
    (22_039, LEXICAL_CALL_WORKER_REF),
    (23_476, ORDERED_BOOLEAN_WORKER_REF),
    (24_373, MODULE_DECLARATION_WORKER_REF),
    (24_925, TRANSITIVE_LEXICAL_WORKER_REF),
];
const REGISTRATION_MAX: usize = 16 * 1024;
const DEADLINE: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, PartialEq, Eq)]
enum WorkerMode {
    Scalar,
    LexicalCalls,
    IntegerOperations,
    AbruptControl,
}

impl WorkerMode {
    const fn argument(self) -> &'static str {
        match self {
            Self::Scalar => "--serve",
            Self::LexicalCalls => "--serve-calls",
            Self::IntegerOperations => "--serve-integers",
            Self::AbruptControl => "--serve-abrupt-control",
        }
    }

    const fn ready_schema(self) -> &'static str {
        match self {
            Self::Scalar => READY_SCHEMA,
            Self::LexicalCalls => CALL_READY_SCHEMA,
            Self::IntegerOperations => INTEGER_READY_SCHEMA,
            Self::AbruptControl => ABRUPT_READY_SCHEMA,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Registration {
    #[serde(rename = "$schema")]
    schema: String,
    schema_version: u16,
    interpreter: PathBuf,
    interpreter_sha256: String,
    worker: PathBuf,
    bootstrap: PathBuf,
    runtime_ref: String,
    grammar: Grammar,
    subject: PythonScalarSubject,
}

impl Registration {
    fn load(root: &Path, path: &Path) -> Result<(Self, Vec<u8>, String), String> {
        require_external_asset(path, root)?;
        let bytes = super::provider_command::read_bounded(path, REGISTRATION_MAX)?;
        admit_json(
            &bytes,
            JsonAdmissionLimits {
                bytes: REGISTRATION_MAX,
                depth: 5,
                nodes: 64,
                token_bytes: 4096,
            },
        )
        .map_err(|error| error.to_string())?;
        let registration: Self =
            parse_strict_json_bytes(&bytes).map_err(|error| error.to_string())?;
        if registration.schema != REGISTRATION_SCHEMA || registration.schema_version != 1 {
            return Err("UNSUPPORTED_PYTHON_SCALAR_REGISTRATION".into());
        }
        require_external_asset(&registration.interpreter, root)?;
        let worker_ref = registration.verify_worker_files(root)?;
        Ok((registration, bytes, worker_ref))
    }

    fn verify_worker_files(&self, root: &Path) -> Result<String, String> {
        if self.worker.file_name() != Some(OsStr::new(WORKER_NAME))
            || self.bootstrap != self.worker.with_file_name(BOOTSTRAP_NAME)
        {
            return Err("PYTHON_SCALAR_WORKER_SIBLING_MISMATCH".into());
        }
        require_external_asset(&self.worker, root)?;
        require_external_asset(&self.bootstrap, root)?;
        let limit = PREVIOUS_WORKERS
            .iter()
            .fold(PYTHON_SCALAR_WORKER.len(), |limit, (length, _)| {
                limit.max(*length)
            });
        let worker = super::provider_command::read_bounded(&self.worker, limit)?;
        let worker_ref = digest(&worker);
        let known = worker == PYTHON_SCALAR_WORKER
            || PREVIOUS_WORKERS
                .iter()
                .any(|(length, identity)| worker.len() == *length && worker_ref == *identity);
        if !known
            || super::provider_command::read_bounded(&self.bootstrap, PYTHON_LEXICAL_WORKER.len())?
                != PYTHON_LEXICAL_WORKER
        {
            return Err("PYTHON_SCALAR_WORKER_BYTES_MISMATCH".into());
        }
        Ok(worker_ref)
    }

    fn revalidate(
        &self,
        root: &Path,
        path: &Path,
        expected: &[u8],
        expected_worker: &str,
    ) -> Result<(), PythonObservationError> {
        let worker_ref = self
            .verify_worker_files(root)
            .map_err(|_| PythonObservationError::HostUnavailable)?;
        if worker_ref != expected_worker {
            return Err(PythonObservationError::HostUnavailable);
        }
        require_external_asset(path, root).map_err(|_| PythonObservationError::HostUnavailable)?;
        let current = super::provider_command::read_bounded(path, REGISTRATION_MAX)
            .map_err(|_| PythonObservationError::HostUnavailable)?;
        if current != expected {
            return Err(PythonObservationError::HostUnavailable);
        }
        Ok(())
    }

    fn command(
        &self,
        cwd: &Path,
        worker_ref: &str,
        bootstrap_ref: &str,
        mode: WorkerMode,
    ) -> Command {
        let mut command = Command::new(&self.interpreter);
        command
            .env_clear()
            .current_dir(cwd)
            .args(["-I", "-S", "-B"])
            .arg(&self.worker)
            .args([
                mode.argument(),
                "--worker-ref",
                worker_ref,
                "--bootstrap-ref",
                bootstrap_ref,
                "--runtime-ref",
                &self.runtime_ref,
            ]);
        #[cfg(windows)]
        if let Some(value) = std::env::var_os("SystemRoot") {
            command.env("SystemRoot", value);
        }
        command
    }

    fn ready(
        &self,
        worker_ref: &str,
        bootstrap_ref: &str,
        mode: WorkerMode,
    ) -> Result<(Vec<u8>, &'static str), String> {
        if std::env::consts::ARCH != "x86_64" {
            return Err("PYTHON_SCALAR_PLATFORM_UNAVAILABLE".into());
        }
        let (profile, limits) = resource_profile()?;
        let mut frame = canonical(&json!({
            "schema": mode.ready_schema(),
            "status": "READY",
            "grammar": self.grammar.wire_name(),
            "profile": profile,
            "limits": limits,
            "worker_ref": worker_ref,
            "bootstrap_ref": bootstrap_ref,
            "runtime_ref": self.runtime_ref,
        }))
        .map_err(|error| error.to_string())?;
        frame.push(b'\n');
        Ok((frame, profile))
    }
}

struct RegisteredScalarHost<'a> {
    root: &'a Path,
    registration_path: &'a Path,
    working_directory: &'a Path,
    registration: Registration,
    registration_bytes: Vec<u8>,
    worker_ref: String,
    bootstrap_ref: String,
    producer: PythonScalarProducer,
    ready: Vec<u8>,
    profile: &'static str,
    mode: WorkerMode,
}

impl<'a> RegisteredScalarHost<'a> {
    fn load_mode(
        root: &'a Path,
        registration_path: &'a Path,
        mode: WorkerMode,
    ) -> Result<Self, String> {
        let (registration, registration_bytes, worker_ref) =
            Registration::load(root, registration_path)?;
        let active_worker = digest(PYTHON_SCALAR_WORKER);
        match mode {
            WorkerMode::LexicalCalls
                if worker_ref != active_worker
                    && worker_ref != LEXICAL_CALL_WORKER_REF
                    && worker_ref != ORDERED_BOOLEAN_WORKER_REF
                    && worker_ref != MODULE_DECLARATION_WORKER_REF
                    && worker_ref != TRANSITIVE_LEXICAL_WORKER_REF
                    && worker_ref != INTEGER_SCALAR_WORKER_REF =>
            {
                return Err("PYTHON_LEXICAL_CALL_WORKER_UNAVAILABLE".into());
            }
            WorkerMode::IntegerOperations
                if worker_ref != active_worker && worker_ref != INTEGER_SCALAR_WORKER_REF =>
            {
                return Err("PYTHON_INTEGER_WORKER_UNAVAILABLE".into());
            }
            WorkerMode::AbruptControl if worker_ref != active_worker => {
                return Err("PYTHON_ABRUPT_CONTROL_WORKER_UNAVAILABLE".into());
            }
            _ => {}
        }
        let bootstrap_ref = digest(PYTHON_LEXICAL_WORKER);
        let producer =
            PythonScalarProducer::new(&worker_ref, &bootstrap_ref, &registration.runtime_ref)
                .map_err(|error| error.to_string())?;
        let (ready, profile) = registration.ready(&worker_ref, &bootstrap_ref, mode)?;
        let working_directory = registration_path
            .parent()
            .ok_or("Missing trusted registration parent")?;
        Ok(Self {
            root,
            registration_path,
            working_directory,
            registration,
            registration_bytes,
            worker_ref,
            bootstrap_ref,
            producer,
            ready,
            profile,
            mode,
        })
    }

    fn revalidate(&self) -> Result<(), PythonObservationError> {
        self.registration.revalidate(
            self.root,
            self.registration_path,
            &self.registration_bytes,
            &self.worker_ref,
        )
    }

    fn exchange(&self, request: Vec<u8>) -> Result<Vec<u8>, PythonObservationError> {
        self.revalidate()?;
        let command = self.registration.command(
            self.working_directory,
            &self.worker_ref,
            &self.bootstrap_ref,
            self.mode,
        );
        let (bytes, status) = run_pinned_input_after_ready(
            command,
            request,
            DEADLINE,
            &self.registration.interpreter_sha256,
            self.ready.clone(),
        )
        .map_err(|_| PythonObservationError::HostUnavailable)?;
        if status != 0 {
            return Err(PythonObservationError::HostUnavailable);
        }
        self.revalidate()?;
        Ok(bytes)
    }
}

pub(super) fn collect_program_callable(
    capture: &NativeProgramCapture<'_>,
    registration: &Path,
    module: &str,
    scope_path: &Path,
    scope_ref: &str,
    mode: super::native_program_command::Mode,
) -> Result<super::native_program_command::Collected, String> {
    use super::native_program_command::{Collected, Mode};

    let finite_calls = matches!(mode, Mode::Calls);
    let root = capture.root();
    let (scope, scope_bytes) = load_import_scope(root, scope_path, scope_ref)?;
    let worker = match mode {
        Mode::Calls => WorkerMode::LexicalCalls,
        Mode::AbruptEvents => WorkerMode::AbruptControl,
        _ => WorkerMode::Scalar,
    };
    let host = RegisteredScalarHost::load_mode(root, registration, worker)?;
    let subject = &host.registration.subject;
    if !mode.uses_python_parameter_model() && !subject.exact_bool_parameters.is_empty() {
        return Err("PYTHON_LINKED_CALLABLE_REQUIRES_ZERO_ARGUMENT_SUBJECT".into());
    }
    let selected = PythonCallableSelection {
        module,
        function: &subject.function,
    };
    let exchange = |request: Vec<u8>| {
        check_contract_subject(subject, &request)?;
        verify_import_scope(root, scope_path, &scope_bytes)?;
        host.exchange(request)
    };
    let result = if finite_calls {
        capture
            .observe_python_calls(selected, &scope, &host.producer, exchange)
            .map(Collected::FiniteCall)
    } else if matches!(mode, Mode::AbruptEvents) {
        capture
            .observe_python_abrupt_control(
                selected,
                &scope,
                &host.producer,
                &subject.exact_bool_parameters,
                exchange,
            )
            .map(Collected::Scalar)
    } else if mode.uses_python_parameter_model() {
        capture
            .observe_python_parameter_model(
                selected,
                &scope,
                &host.producer,
                &subject.exact_bool_parameters,
                exchange,
            )
            .map(Collected::Scalar)
    } else {
        capture
            .observe_python(selected, &scope, &host.producer, exchange)
            .map(Collected::Scalar)
    };
    host.revalidate().map_err(|error| error.to_string())?;
    verify_import_scope(root, scope_path, &scope_bytes).map_err(|error| error.to_string())?;
    result.map_err(|error| error.to_string())
}

fn candidate_host_error(failure: impl std::fmt::Display) -> MigrationError {
    MigrationError {
        code: "NATIVE_OBSERVATION_UNAVAILABLE".into(),
        message: failure.to_string(),
        transaction_ref: None,
    }
}

pub(super) fn inspect_candidate(
    root: &Path,
    registration_path: &Path,
    workspace: &CandidateWorkspace,
    retained: NativeCandidateSelection<'_>,
    mode: NativeCandidateMode,
) -> Result<HypotheticalNativeBodyInspection, MigrationError> {
    let worker = match mode {
        NativeCandidateMode::ScalarSensitivity => WorkerMode::Scalar,
        NativeCandidateMode::FiniteCallReturn | NativeCandidateMode::OriginalCallDependencies => {
            WorkerMode::LexicalCalls
        }
        NativeCandidateMode::IntegerDomain => WorkerMode::IntegerOperations,
    };
    let host = RegisteredScalarHost::load_mode(root, registration_path, worker)
        .map_err(candidate_host_error)?;
    let subject = &host.registration.subject;
    let exchange = |request| host.exchange(request);
    let result = match mode {
        NativeCandidateMode::ScalarSensitivity => observe_python_candidate_sensitivity(
            workspace,
            retained,
            subject,
            &host.producer,
            exchange,
        ),
        NativeCandidateMode::FiniteCallReturn => observe_python_candidate_call_return(
            workspace,
            retained,
            subject,
            &host.producer,
            exchange,
        ),
        NativeCandidateMode::IntegerDomain => observe_python_candidate_integer_domain(
            workspace,
            retained,
            subject,
            &host.producer,
            exchange,
        ),
        NativeCandidateMode::OriginalCallDependencies => {
            observe_python_candidate_call_module_boundaries(
                workspace,
                retained,
                subject,
                &host.producer,
                exchange,
            )
        }
    };
    host.revalidate().map_err(candidate_host_error)?;
    result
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
        Err(failure) => {
            writeln!(
                error,
                "Python scalar observation failed: {}",
                readable_text(&failure)
            )?;
            Ok(super::EXIT_USAGE)
        }
    }
}

#[derive(Clone, Copy)]
enum ScalarInspection {
    Observation,
    IntegerOperations,
    Flow,
    ReturnSensitivity,
    CallReturn,
    CallTopology,
    CallSensitivity,
    CallModuleBoundaries,
}

fn collect(arguments: &[String]) -> Result<Vec<u8>, String> {
    let [root, registration_path, mode @ ..] = arguments else {
        return Err(format!("usage: {USAGE}"));
    };
    let (inspection, authored) = match mode {
        [] => (ScalarInspection::Observation, None),
        [flag] if flag == "--integer-domains" => (ScalarInspection::IntegerOperations, None),
        [flag] if flag == "--flow" => (ScalarInspection::Flow, None),
        [flag] if flag == "--return-sensitivity" => (ScalarInspection::ReturnSensitivity, None),
        [flag] if flag == "--call-return" => (ScalarInspection::CallReturn, None),
        [flag] if flag == "--call-topology" => (ScalarInspection::CallTopology, None),
        [flag] if flag == "--call-sensitivity" => (ScalarInspection::CallSensitivity, None),
        [flag] if flag == "--call-module-boundaries" => {
            (ScalarInspection::CallModuleBoundaries, None)
        }
        [flag, module, scope_path, scope_ref]
            if matches!(flag.as_str(), "--contract" | "--contract-call-return") =>
        {
            (
                ScalarInspection::Observation,
                Some((
                    module.as_str(),
                    Path::new(scope_path),
                    scope_ref.as_str(),
                    flag == "--contract-call-return",
                )),
            )
        }
        _ => return Err(format!("usage: {USAGE}")),
    };
    let root = Path::new(root)
        .canonicalize()
        .map_err(|error| error.to_string())?;
    let authored = authored
        .map(|(module, scope_path, scope_ref, call_returns)| {
            load_import_scope(&root, scope_path, scope_ref)
                .map(|(scope, bytes)| (module, scope_path, scope, bytes, call_returns))
        })
        .transpose()?;
    let lexical_calls = matches!(
        inspection,
        ScalarInspection::CallReturn
            | ScalarInspection::CallTopology
            | ScalarInspection::CallSensitivity
            | ScalarInspection::CallModuleBoundaries
    ) || authored
        .as_ref()
        .is_some_and(|(_, _, _, _, call_returns)| *call_returns);
    let worker_mode = if matches!(inspection, ScalarInspection::IntegerOperations) {
        WorkerMode::IntegerOperations
    } else if lexical_calls {
        WorkerMode::LexicalCalls
    } else {
        WorkerMode::Scalar
    };
    let host = RegisteredScalarHost::load_mode(&root, Path::new(registration_path), worker_mode)?;
    if lexical_calls && authored.is_none() {
        return inspect_registered_calls(&root, &host, inspection);
    }
    let exchange = |request| host.exchange(request);
    if let Some((module, scope_path, scope, scope_bytes, call_returns)) = authored {
        let subject = &host.registration.subject;
        if !subject.exact_bool_parameters.is_empty() {
            return Err("PYTHON_AUTHORED_RETURN_REQUIRES_ZERO_ARGUMENT_SUBJECT".into());
        }
        let selected = PythonCallableSelection {
            module,
            function: &subject.function,
        };
        let execute = |request: Vec<u8>| {
            check_contract_subject(subject, &request)?;
            host.revalidate()?;
            verify_import_scope(&root, scope_path, &scope_bytes)?;
            exchange(request)
        };
        let result = if call_returns {
            observe_python_authored_call_return(&root, selected, &scope, &host.producer, execute)
                .map_err(|error| error.to_string())
                .and_then(|report| super::native_return_command::serialize_call_return(&report))
        } else {
            observe_python_authored_native_return(&root, selected, &scope, &host.producer, execute)
                .map_err(|error| error.to_string())
                .and_then(|report| super::native_return_command::serialize(&report))
        };
        host.revalidate().map_err(|error| error.to_string())?;
        verify_import_scope(&root, scope_path, &scope_bytes).map_err(|error| error.to_string())?;
        return result;
    }
    serialize_scalar_inspection(
        &root,
        &host.registration,
        &host.registration_bytes,
        host.profile,
        &host.producer,
        exchange,
        inspection,
    )
}

fn inspect_registered_calls(
    root: &Path,
    host: &RegisteredScalarHost,
    inspection: ScalarInspection,
) -> Result<Vec<u8>, String> {
    let exchange = |request| host.exchange(request);
    let subject = &host.registration.subject;
    let report = match inspection {
        ScalarInspection::CallTopology => {
            observe_python_native_call_topology(root, subject, &host.producer, exchange)
        }
        ScalarInspection::CallSensitivity => {
            observe_python_native_call_sensitivity(root, subject, &host.producer, exchange)
        }
        ScalarInspection::CallModuleBoundaries => {
            observe_python_native_call_module_boundaries(root, subject, &host.producer, exchange)
        }
        _ => observe_python_native_call_return(root, subject, &host.producer, exchange),
    }
    .map_err(|error| error.to_string())?;
    host.revalidate().map_err(|error| error.to_string())?;
    canonical(&report).map_err(|error| error.to_string())
}

fn serialize_scalar_inspection(
    root: &Path,
    registration: &Registration,
    registration_bytes: &[u8],
    profile: &str,
    producer: &PythonScalarProducer,
    exchange: impl FnOnce(Vec<u8>) -> Result<Vec<u8>, PythonObservationError>,
    inspection: ScalarInspection,
) -> Result<Vec<u8>, String> {
    if matches!(inspection, ScalarInspection::ReturnSensitivity) {
        let (result, sensitivity) =
            observe_python_scalar_sensitivity(root, &registration.subject, producer, exchange)
                .map_err(|error| error.to_string())?;
        return super::native_return_command::serialize_sensitivity(
            "python",
            None,
            &projection(registration, registration_bytes, profile, &result),
            sensitivity.as_ref(),
        );
    }
    let (result, flow) = match inspection {
        ScalarInspection::Flow => {
            observe_python_scalar_flow(root, &registration.subject, producer, exchange)
                .map(|(report, flow)| (report, Some(flow)))
        }
        ScalarInspection::IntegerOperations => {
            observe_python_integer_scalar(root, &registration.subject, producer, exchange)
                .map(|report| (report, None))
        }
        _ => observe_python_scalar(root, &registration.subject, producer, exchange)
            .map(|report| (report, None)),
    }
    .map_err(|error| error.to_string())?;
    let receipt = projection(registration, registration_bytes, profile, &result);
    let value = if let Some(flow) = flow {
        json!({
            "$schema":"urn:fortress:derived:v1:native-scalar-flow-inspection",
            "schema_version":1,
            "language":"python",
            "scope":"SCOPED_EXPLICIT_TRANSFERS",
            "requested_occurrence":null,
            "selection":"BOUND",
            "native_receipt":receipt,
            "flow":flow,
        })
    } else {
        receipt
    };
    canonical(&value).map_err(|error| error.to_string())
}

fn check_contract_subject(
    expected: &PythonScalarSubject,
    core_request: &[u8],
) -> Result<(), PythonObservationError> {
    #[derive(Deserialize)]
    struct SelectedSubject {
        source_path: String,
        source_ref: String,
        function: String,
        parameter_domains: Vec<String>,
    }
    // This request is built from the original source capture by Snapshot Governance.
    let actual: SelectedSubject =
        parse_strict_json_bytes(core_request).map_err(|_| PythonScalarError::Binding)?;
    if actual.source_path != expected.source_path
        || actual.source_ref != expected.source_ref
        || actual.function != expected.function
        || actual.parameter_domains.len() != expected.exact_bool_parameters.len()
        || actual
            .parameter_domains
            .iter()
            .any(|domain| domain != "BOOL")
    {
        return Err(PythonScalarError::Binding.into());
    }
    Ok(())
}

fn projection(
    registration: &Registration,
    registration_bytes: &[u8],
    profile: &str,
    result: &ActualPythonScalarObservation,
) -> Value {
    let integer_operations = result.request().uses_integer_operations();
    let observation = match result.outcome() {
        NativeBodyOutcome::Lowered(body) => {
            let output = result.inferred_output().and_then(|domain| {
                if integer_operations {
                    NativeScalarOutputBound::from_inference(body.result(), domain)
                        .map(|bound| json!(bound))
                } else {
                    Some(json!(domain))
                }
            });
            let inference = output.map_or_else(
                || json!({"status":"UNAVAILABLE","output_domain":null}),
                |domain| json!({"status":"UPPER_BOUND_UNDER_EXACT_INPUT_ASSUMPTIONS","output_domain":domain}),
            );
            json!({
                "status":"LOWERED",
                "binding":body.binding(),
                "parameters":body.parameters(),
                "locals":body.locals(),
                "result_scalar":body.result(),
                "body":body.body(),
                "inference":inference,
            })
        }
        NativeBodyOutcome::Unavailable(reason) => json!({
            "status":"UNAVAILABLE",
            "code":reason.code(),
            "location":reason.location(),
        }),
    };
    json!({
        "$schema": if integer_operations { INTEGER_OBSERVATION_SCHEMA } else { OBSERVATION_SCHEMA },
        "schema_version": if integer_operations { 2 } else { 1 },
        "evaluation": result.evaluation_key(),
        "registration_ref": digest(registration_bytes),
        "interpreter_ref": registration.interpreter_sha256,
        "grammar": registration.grammar.wire_name(),
        "resource_profile": profile,
        "worker_timeout_ms": DEADLINE.as_millis(),
        "request": result.request(),
        "observation": observation,
        "scope": {
            "execution": "NOT_RUN",
            "runtime_argument_types": "UNPROVEN",
            "canonical_model": "NOT_INCLUDED",
            "assessment": "NOT_PERFORMED",
        },
    })
}
