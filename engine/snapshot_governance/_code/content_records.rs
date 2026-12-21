//! Snapshot-local JSON record verification for governed collections.

use jsonschema::{Retrieve, Uri, Validator};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

use super::ContentObservation as Observation;
use crate::contract_coherency::{ContentCollection, ContentRepresentation, RecordReference};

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
    fn record(&self, path: &str, validator: &Validator) -> Result<String, Observation> {
        if super::content_extension(path) != Some("json") {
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
        let schema = owned(self.owner, self.schema);
        let scope = owned(self.owner, self.scope);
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
                        references: BTreeMap::new(),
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

pub(super) struct Collection<'a> {
    pub module: &'a str,
    pub scope: &'a str,
    pub references: &'a [RecordReference],
    pub paths: Vec<&'a str>,
}

#[derive(Default)]
struct Target<'a> {
    records: BTreeMap<&'a str, &'a str>,
    unresolved: bool,
}

fn resolve_field(
    record: &Value,
    link: &RecordReference,
    target: Option<&Target<'_>>,
) -> Result<Vec<String>, Observation> {
    let Some(target) = target else {
        return Err(invalid(&format!(
            "reference {} targets an absent record collection {} {}",
            link.field, link.module, link.scope
        )));
    };
    let values = match record.get(&link.field) {
        Some(Value::Array(values)) => values.as_slice(),
        Some(value) => std::slice::from_ref(value),
        None => {
            return Err(invalid(&format!(
                "required reference field {} is missing",
                link.field
            )));
        }
    };
    let mut paths = Vec::new();
    for value in values {
        let Some(id) = value
            .as_str()
            .filter(|id| !id.is_empty() && id.trim() == *id)
        else {
            return Err(invalid(&format!(
                "reference {} requires stable string identities",
                link.field
            )));
        };
        let Some(path) = target.records.get(id) else {
            let reason = format!(
                "reference {} cannot resolve {id} in {} {}",
                link.field, link.module, link.scope
            );
            return Err(if target.unresolved {
                unresolved(&reason)
            } else {
                invalid(&reason)
            });
        };
        paths.push((*path).to_owned());
    }
    Ok(paths)
}

// Resolve against one immutable index so reciprocal links and traversal order
// cannot change which identities exist. Each target's own obligations still apply.
pub(super) fn resolve_references(
    files: &BTreeMap<String, Vec<u8>>,
    collections: &[Collection<'_>],
    facts: &mut BTreeMap<String, Observation>,
) {
    if collections.iter().all(|c| c.references.is_empty()) {
        return;
    }
    let mut index = BTreeMap::new();
    for collection in collections {
        let mut target = Target::default();
        for &path in &collection.paths {
            match facts.get(path) {
                Some(Observation::Record { identity, .. }) => {
                    target.records.insert(identity.as_str(), path);
                }
                Some(Observation::Unresolved { .. }) => target.unresolved = true,
                _ => {}
            }
        }
        index.insert((collection.module, collection.scope), target);
    }
    let mut resolved = Vec::new();
    for collection in collections.iter().filter(|c| !c.references.is_empty()) {
        for &path in &collection.paths {
            if !matches!(facts.get(path), Some(Observation::Record { .. })) {
                continue;
            }
            let links = parse_json(&files[path]).and_then(|record| {
                collection
                    .references
                    .iter()
                    .map(|link| {
                        let target = index.get(&(link.module.as_str(), link.scope.as_str()));
                        Ok((link.field.clone(), resolve_field(&record, link, target)?))
                    })
                    .collect::<Result<BTreeMap<_, _>, Observation>>()
            });
            resolved.push((path, links));
        }
    }
    for (path, links) in resolved {
        match links {
            Err(issue) => {
                facts.insert(path.into(), issue);
            }
            Ok(paths) => {
                if let Some(Observation::Record { references, .. }) = facts.get_mut(path) {
                    *references = paths;
                }
            }
        }
    }
}

pub(super) fn owned(owner: &str, relative: &str) -> String {
    if owner.is_empty() {
        relative.into()
    } else {
        format!("{owner}/{relative}")
    }
}

pub(super) fn verify_dependents(
    owner: &str,
    declaration: &ContentCollection,
    paths: &[&str],
    files: &BTreeMap<String, Vec<u8>>,
    facts: &mut BTreeMap<String, Observation>,
) -> bool {
    let role =
        crate::filing::governed_content_role(&declaration.scope, declaration.role.as_deref());
    let mut substantive = false;
    match &declaration.representation {
        ContentRepresentation::External { manifest } => {
            let binding = owned(owner, manifest);
            let record = match facts.get(&binding) {
                Some(Observation::Record { .. }) => parse_json(&files[&binding]),
                Some(Observation::Unresolved { .. }) => {
                    Err(unresolved("source manifest is unresolved"))
                }
                _ => Err(invalid("source manifest requires a validated record")),
            };
            let pins = record.and_then(|value| source_bindings(owner, paths, &value));
            for &path in paths {
                let bytes = &files[path];
                let digest = format!("{:x}", Sha256::digest(bytes));
                let fact = match &pins {
                    Err(issue) => issue.clone(),
                    Ok(map) if map.get(path) != Some(&digest) => {
                        invalid("original bytes differ from the recorded source identity")
                    }
                    Ok(_) if bytes.is_empty() => invalid("external source is empty"),
                    Ok(_)
                        if super::content_extension(path) == Some("txt")
                            && std::str::from_utf8(bytes).is_ok_and(|text| {
                                !crate::documentation::substantive_payload(text)
                            }) =>
                    {
                        invalid("source text lacks substantive content")
                    }
                    Ok(_) => {
                        substantive = true;
                        Observation::External {
                            manifest: binding.clone(),
                            digest: format!("sha256:{digest}"),
                        }
                    }
                };
                facts.insert(path.into(), fact);
            }
        }
        ContentRepresentation::Derived { inputs } => {
            let fact = match paths {
                [path]
                    if role.as_deref() == Some("index")
                        && super::content_extension(path) == Some("json") =>
                {
                    reproduce_index(owner, inputs, &files[*path], files, facts)
                        .unwrap_or_else(std::convert::identity)
                }
                _ => unresolved("no registered reproduction for this output set"),
            };
            for &path in paths {
                facts.insert(path.into(), fact.clone());
            }
        }
        ContentRepresentation::EngineeringInputs
        | ContentRepresentation::Markdown { .. }
        | ContentRepresentation::LiteralText { .. }
        | ContentRepresentation::Records { .. } => {
            for &path in paths {
                facts.insert(
                    path.into(),
                    unresolved("independent collection requires direct assessment"),
                );
            }
        }
    }
    substantive
}

fn source_bindings(
    owner: &str,
    paths: &[&str],
    value: &Value,
) -> Result<BTreeMap<String, String>, Observation> {
    match (value.get("source"), value.get("sources"), paths) {
        (Some(Value::String(pin)), None, [path]) => {
            Ok(BTreeMap::from([((*path).to_owned(), pin.clone())]))
        }
        (None, Some(Value::Object(pins)), _) if paths.len() > 1 && paths.len() == pins.len() => {
            paths
                .iter()
                .map(|&path| {
                    let relative = path
                        .strip_prefix(owner)
                        .unwrap_or(path)
                        .trim_start_matches('/');
                    let digest = pins.get(relative).and_then(Value::as_str).ok_or_else(|| {
                        invalid("source manifest does not cover the declared paths")
                    })?;
                    Ok((path.into(), digest.into()))
                })
                .collect()
        }
        _ => Err(invalid("missing or conflicting source identities")),
    }
}

fn reproduce_index(
    owner: &str,
    inputs: &[String],
    output: &[u8],
    files: &BTreeMap<String, Vec<u8>>,
    facts: &BTreeMap<String, Observation>,
) -> Result<Observation, Observation> {
    let mut identities = std::collections::BTreeSet::new();
    let mut dependencies = BTreeMap::new();
    for input in inputs {
        let key = owned(owner, input);
        let prefix = format!("{key}/");
        let mut found = false;
        let children = facts
            .range(prefix.clone()..)
            .take_while(|(path, _)| path.starts_with(&prefix));
        for (path, fact) in facts.get_key_value(&key).into_iter().chain(children) {
            let Observation::Record { identity, .. } = fact else {
                return Err(unresolved("index requires verified record inputs"));
            };
            if !identities.insert(identity) {
                return Err(invalid("duplicate or overlapping index input identity"));
            }
            dependencies.insert(
                path.clone(),
                format!("sha256:{:x}", Sha256::digest(&files[path])),
            );
            found = true;
        }
        if !found {
            return Err(invalid("declared index input is absent"));
        }
    }
    let bytes =
        serde_json::to_vec(&identities).map_err(|_| unresolved("cannot reproduce record index"))?;
    if bytes != output {
        return Err(invalid(
            "index differs from the reproduced record identities",
        ));
    }
    Ok(Observation::DerivedIndex {
        inputs: dependencies,
        digest: format!("sha256:{:x}", Sha256::digest(&bytes)),
    })
}
