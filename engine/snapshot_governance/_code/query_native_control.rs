//! Read-only paging for explicitly prepared, source-bound native control observations.

use std::collections::BTreeMap;
use std::sync::atomic::AtomicBool;

use serde::Serialize;
use serde_json::{Value, json};

use crate::behavioral_realization::{NativeControlEventObservation, NativeControlEventOutcome};
use crate::program_semantics::native_callable::LinkedNativeCallable;

use super::{ExplainParameters, ExplanationPage, QueryError, QueryRecord, QueryService, digest};

const MAX_NATIVE_BYTES: usize = 1024 * 1024;
const MAX_NATIVE_SUBJECTS: usize = 8;

/// Exact selected native control events ready to attach to one immutable inspection.
#[derive(Serialize)]
pub struct NativeControlQuery {
    source_ref: String,
    inventory: Value,
    subjects: BTreeMap<String, NativeControlExplanation>,
}

#[derive(Serialize)]
struct NativeControlExplanation {
    description: Value,
    records: Vec<QueryRecord>,
}

impl NativeControlQuery {
    pub(crate) fn prepare(
        source_ref: String,
        analysis: &crate::audit::ComposedBehavioralEvents<'_>,
    ) -> Result<Self, QueryError> {
        let native = analysis.native();
        if analysis.events().is_empty() || analysis.events().len() > MAX_NATIVE_SUBJECTS {
            return Err(QueryError::new(
                "RESOURCE_LIMIT",
                "native inspection selection exceeds its subject limit",
            ));
        }
        let mut catalog = Vec::new();
        let mut subjects = BTreeMap::new();
        for (callable, event) in native.callables().zip(analysis.events()) {
            let subject = NativeControlExplanation::prepare(
                callable,
                event,
                &source_ref,
                native.original_source_view_ref(),
            )?;
            catalog.push(subject.description["subject"].clone());
            subjects.insert(callable.slot_ref().to_owned(), subject);
        }
        if subjects.len() != analysis.events().len() || subjects.len() != native.callables().len() {
            return Err(QueryError::new(
                "STATE_MISMATCH",
                "native inspection population is inconsistent",
            ));
        }
        let inventory = json!({
            "scope":"SELECTED_NATIVE_LOCAL_CONTROL",
            "freshness":"RETAINED_OBSERVATION_AT_LOAD","source_at_load":source_ref,
            "original_source_view_ref":native.original_source_view_ref(),
            "source_manifest_digest":native.source_manifest_digest(),
            "authority_binding_digest":native.authority_binding_digest(),
            "subjects":catalog,"available_through":"explain",
            "runtime_execution":"NOT_RUN","canonical_conformance":"NOT_EVALUATED",
        });
        let result = Self {
            source_ref,
            inventory,
            subjects,
        };
        let bytes = serde_json::to_vec(&result)
            .map_err(|e| QueryError::new("INVALID_INPUT", e.to_string()))?;
        if bytes.len() > MAX_NATIVE_BYTES {
            return Err(QueryError::new(
                "RESOURCE_LIMIT",
                "native inspection exceeds its retained byte limit",
            ));
        }
        Ok(result)
    }

    pub(super) fn inventory(&self) -> Value {
        self.inventory.clone()
    }
}

impl NativeControlExplanation {
    fn prepare(
        callable: &LinkedNativeCallable,
        event: &NativeControlEventObservation,
        source_ref: &str,
        original_source_view_ref: &str,
    ) -> Result<Self, QueryError> {
        let selector = callable.slot_ref();
        if event.slot_ref() != selector || event.occurrence_ref() != callable.body().binding() {
            return Err(QueryError::new(
                "STATE_MISMATCH",
                "native control occurrence is inconsistent",
            ));
        }
        let owner = callable
            .declared_source_owner()
            .map(crate::implementation_observation::SourceOwnership::owner);
        let mut records = Vec::new();
        let (status, reason, unsupported_semantics) = match event.outcome() {
            NativeControlEventOutcome::Observed { graph } => {
                let scope = owner.unwrap_or("UNAVAILABLE");
                append_records(&mut records, selector, scope, "event", graph.events())?;
                append_records(&mut records, selector, scope, "edge", graph.edges())?;
                ("OBSERVED", None, Some(graph.unsupported_semantics()))
            }
            NativeControlEventOutcome::Unavailable { reason } => {
                ("UNAVAILABLE", Some(reason), None)
            }
        };
        let description = json!({
            "subject":{
                "selector":selector,"language":callable.language(),
                "namespace":callable.namespace(),"function":callable.function(),
                "source_path":callable.source_path(),"source_ref":callable.source_ref(),
                "original_declared_owner":owner,"status":status,
            },
            "occurrence_ref":event.occurrence_ref(),
            "link_ref":callable.link_ref(),"origin_ref":callable.origin_ref(),
            "exchange_ref":callable.exchange_ref(),"evaluation_key":callable.evaluation(),
            "original_source_view_ref":original_source_view_ref,
            "source_at_load":source_ref,"freshness":"RETAINED_OBSERVATION_AT_LOAD",
            "reason":reason,"unsupported_semantics":unsupported_semantics,
            "native_recovery":"NOT_EVALUATED","native_effect_reachability":"UNESTABLISHED",
            "native_exception_identity":"UNESTABLISHED","cross_language_control_flow":"UNESTABLISHED",
            "native_checkpoint_fulfillment":"NOT_EVALUATED","native_bypass_analysis":"NOT_EVALUATED",
            "runtime_execution":"NOT_RUN", "canonical_conformance":"NOT_EVALUATED",
        });
        Ok(Self {
            description,
            records,
        })
    }
}

fn append_records<T: Serialize>(
    records: &mut Vec<QueryRecord>,
    selector: &str,
    scope: &str,
    kind: &str,
    rows: &[T],
) -> Result<(), QueryError> {
    for (ordinal, row) in rows.iter().enumerate() {
        records.push(QueryRecord {
            id: format!("{selector}:{kind}:{ordinal}"),
            kind: format!("native_control_{kind}"),
            scope_ref: scope.into(),
            value: serde_json::to_value(row)
                .map_err(|cause| QueryError::new("INVALID_INPUT", cause.to_string()))?,
        });
    }
    Ok(())
}

impl QueryService {
    /// Attaches a typed compile-only product prepared by the explicitly trusted local host.
    ///
    /// # Errors
    /// Refuses a different observed source, a duplicate attachment, or invalid encoding.
    pub fn with_native_control(mut self, native: NativeControlQuery) -> Result<Self, QueryError> {
        if native.source_ref != self.input.source_ref || self.native_control.is_some() {
            return Err(QueryError::new(
                "STATE_MISMATCH",
                "native inspection and loaded source differ or were already joined",
            ));
        }
        self.state_ref = digest(&json!([self.state_ref, native]))?;
        self.native_control = Some(native);
        Ok(self)
    }

    pub(super) fn explain_native_control(
        &self,
        parameters: &ExplainParameters,
        cancelled: &AtomicBool,
    ) -> Result<Option<ExplanationPage>, QueryError> {
        let Some(subject) = self
            .native_control
            .as_ref()
            .and_then(|native| native.subjects.get(&parameters.selector))
        else {
            return Ok(None);
        };
        let all = (0..subject.records.len()).collect::<Vec<_>>();
        let key = digest(&json!(["native_control", parameters.selector]))?;
        let evidence =
            self.page_records(&subject.records, &all, &parameters.page, &key, cancelled)?;
        Ok(Some(ExplanationPage {
            selector: parameters.selector.clone(),
            description: subject.description.clone(),
            evidence,
        }))
    }
}
