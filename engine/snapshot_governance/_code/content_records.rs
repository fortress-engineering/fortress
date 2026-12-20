//! Snapshot-local JSON record verification for governed collections.

use jsonschema::{Retrieve, Uri, Validator};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

use super::ContentObservation as Observation;

struct SnapshotOnly;

impl Retrieve for SnapshotOnly {
    fn retrieve(&self, _: &Uri<String>) -> Result<Value, Box<dyn std::error::Error + Send + Sync>> {
        Err("external schema retrieval is not admitted".into())
    }
}

pub(super) struct Records<'a> {
    pub files: &'a BTreeMap<String, Vec<u8>>,
    pub owner: &'a str,
    pub scope: &'a str,
    pub schema: &'a str,
    pub identity: &'a str,
    pub members: Option<&'a [String]>,
}

fn invalid(reason: &str) -> Observation {
    Observation::Invalid {
        reason: reason.into(),
    }
}

fn unresolved(reason: &str) -> Observation {
    Observation::Unresolved {
        reason: reason.into(),
    }
}

fn parse_json(bytes: &[u8]) -> Result<Value, Observation> {
    crate::wire::parse_strict_json_bytes(bytes)
        .map_err(|_| invalid("invalid JSON or duplicate keys"))
}

fn compile_schema(bytes: &[u8]) -> Result<(Validator, Observation), Observation> {
    let schema = parse_json(bytes)?;
    if schema
        .get("$schema")
        .is_some_and(|v| v != "https://json-schema.org/draft/2020-12/schema")
    {
        return Err(unresolved("unregistered JSON Schema dialect"));
    }
    jsonschema::draft202012::meta::validate(&schema).map_err(|_| invalid("invalid JSON Schema"))?;
    if schema["type"] != "object" {
        return Err(unresolved("record schema must establish object structure"));
    }
    let validator = jsonschema::draft202012::options()
        .with_retriever(SnapshotOnly)
        .build(&schema)
        .map_err(|_| unresolved("schema cannot be compiled from the supplied snapshot"))?;
    if schema["properties"]
        .as_object()
        .is_none_or(serde_json::Map::is_empty)
        && schema["required"].as_array().is_none_or(Vec::is_empty)
    {
        return Err(unresolved("record schema has no declared fields"));
    }
    Ok((
        validator,
        Observation::Schema {
            digest: format!("sha256:{:x}", Sha256::digest(bytes)),
            id: schema.get("$id").and_then(Value::as_str).map(str::to_owned),
        },
    ))
}

impl Records<'_> {
    fn owned(&self, relative: &str) -> String {
        if self.owner.is_empty() {
            relative.into()
        } else {
            format!("{}/{relative}", self.owner)
        }
    }

    fn record(&self, path: &str, validator: &Validator) -> Result<String, Observation> {
        if std::path::Path::new(path)
            .extension()
            .and_then(std::ffi::OsStr::to_str)
            != Some("json")
        {
            return Err(invalid("record requires canonical JSON"));
        }
        let value = parse_json(&self.files[path])?;
        if !validator.is_valid(&value) {
            return Err(invalid("record violates the declared JSON Schema"));
        }
        value
            .get(self.identity)
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty() && id.trim() == *id)
            .map(str::to_owned)
            .ok_or_else(|| invalid("record lacks a canonical stable identity"))
    }

    pub(super) fn assess(
        &self,
        paths: &[&str],
        observations: &mut BTreeMap<String, Observation>,
    ) -> bool {
        let schema = self.owned(self.schema);
        let scope = self.owned(self.scope);
        let compiled = self
            .files
            .get(&schema)
            .ok_or_else(|| invalid("required schema is absent"))
            .and_then(|bytes| compile_schema(bytes));
        let validator = match compiled {
            Ok((validator, fact)) => {
                observations.entry(schema.clone()).or_insert(fact);
                validator
            }
            Err(issue) => {
                observations.insert(scope, issue);
                for &path in paths {
                    observations.insert(path.into(), unresolved("no admissible record schema"));
                }
                return false;
            }
        };
        let mut ids = BTreeMap::<String, Vec<&str>>::new();
        let mut valid = true;
        for &path in paths {
            if path == schema {
                continue;
            }
            match self.record(path, &validator) {
                Ok(id) => ids.entry(id).or_default().push(path),
                Err(issue) => {
                    observations.insert(path.into(), issue);
                    valid = false;
                }
            }
        }
        if ids.is_empty() {
            observations.insert(scope, invalid("no valid records in declared collection"));
            return false;
        }
        if self
            .members
            .is_some_and(|expected| ids.keys().ne(expected.iter()))
        {
            observations.insert(
                scope,
                invalid("record identities differ from the declared membership"),
            );
            valid = false;
        }
        for (identity, sources) in ids {
            if let [path] = sources.as_slice() {
                observations.insert(
                    (*path).into(),
                    Observation::Record {
                        identity,
                        schema: schema.clone(),
                    },
                );
            } else {
                for path in sources {
                    observations.insert(
                        path.into(),
                        invalid("duplicate record identity in collection"),
                    );
                }
                valid = false;
            }
        }
        valid
    }
}
