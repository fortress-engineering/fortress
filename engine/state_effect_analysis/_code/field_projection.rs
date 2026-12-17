//! Bounded, evaluation-local aggregation of borrowed PSM field membership.

use std::collections::{BTreeMap, BTreeSet};

use crate::program_semantics::{ExecutableSymbol, ProgramSemanticModel};

// Optional scratch is bounded before any index allocation. Existing model and
// preparation charges are unchanged; refusal uses the original complete scan.
pub(super) const FIELD_PROJECTION_SCRATCH_BYTES: usize = 16 * 1024 * 1024;
pub(super) type FieldProjection<'a> = BTreeMap<&'a str, [BTreeSet<&'a str>; 2]>;

pub(super) fn field_projection_index<'a>(
    psm: &'a ProgramSemanticModel,
    symbols: &BTreeMap<&str, &ExecutableSymbol>,
    max_bytes: usize,
) -> Option<FieldProjection<'a>> {
    // Conservative independent reserves for each possible set entry and each
    // symbol bucket include standard-container headers, spare node capacity,
    // and alignment. All field strings and symbol keys are borrowed.
    let mut records = psm.state_reads().len().checked_add(psm.mutations().len())?;
    let mut owners = symbols.len();
    for graph in psm.native_graphs().into_iter().flatten() {
        owners = owners.checked_add(graph.symbols.len())?;
        // A read-modify-write contributes to both membership sets.
        records = records.checked_add(graph.state_accesses.len().checked_mul(2)?)?;
    }
    let charge = records
        .checked_mul(512)?
        .checked_add(owners.checked_mul(2048)?)?
        .checked_add(std::mem::size_of::<FieldProjection<'_>>())?;
    if charge > max_bytes
        || psm
            .state_reads()
            .iter()
            .any(|read| !symbols.contains_key(read.symbol()))
        || psm
            .mutations()
            .iter()
            .any(|mutation| !symbols.contains_key(mutation.symbol()))
    {
        return None;
    }
    let mut fields = FieldProjection::new();
    for (symbol, field, slot) in memberships(psm) {
        fields.entry(symbol).or_default()[slot].insert(field);
    }
    Some(fields)
}

// Both the bounded index and its scan fallback consume precisely the same
// direct accesses. A transitive effect does not confer a local field access.
fn memberships(psm: &ProgramSemanticModel) -> impl Iterator<Item = (&str, &str, usize)> {
    let reads = psm
        .state_reads()
        .iter()
        .filter_map(|item| Some((item.symbol(), item.place().field_name()?, 0)));
    let writes = psm
        .mutations()
        .iter()
        .filter_map(|item| Some((item.symbol(), item.target().field_name()?, 1)));
    let native = psm
        .native_graphs()
        .into_iter()
        .flatten()
        .flat_map(|graph| &graph.state_accesses)
        .flat_map(|access| {
            let symbol = access.symbol.as_str();
            let field = access.field.as_str();
            [
                access.read.then_some((symbol, field, 0)),
                access.write.then_some((symbol, field, 1)),
            ]
            .into_iter()
            .flatten()
        });
    reads.chain(writes).chain(native)
}

pub(super) fn symbol_fields(
    psm: &ProgramSemanticModel,
    symbol: &str,
    index: Option<&FieldProjection<'_>>,
) -> [Vec<String>; 2] {
    if let Some(fields) = index {
        return fields.get(symbol).map_or_else(Default::default, |names| {
            names
                .each_ref()
                .map(|set| set.iter().copied().map(str::to_owned).collect())
        });
    }
    let mut names: [BTreeSet<&str>; 2] = Default::default();
    for (owner, field, slot) in memberships(psm) {
        if owner == symbol {
            names[slot].insert(field);
        }
    }
    names.map(|set| set.into_iter().map(str::to_owned).collect())
}
