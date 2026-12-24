use anyhow::{Context, Result};
use revx_core::{BinaryRecord, Reference, ReferenceKind};
use revx_workspace::Workspace;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

const MAX_MATCH_FUNCTIONS: usize = 2000;

#[derive(Debug, Clone, Default)]
struct FunctionFeatures {
    name: String,
    address: u64,
    size: u64,
    callees: BTreeSet<String>,
    string_ref_count: usize,
    call_site_count: usize,
}

fn resolve_binary(ws: &Workspace, query: &str) -> Result<BinaryRecord> {
    let binaries = ws.binary_record_list()?;
    if let Some(found) = binaries.iter().find(|binary| binary.id == query) {
        return Ok(found.clone());
    }
    if let Some(found) = binaries.iter().find(|binary| binary.path == query) {
        return Ok(found.clone());
    }
    if let Some(found) = binaries.iter().find(|binary| binary.path.ends_with(query)) {
        return Ok(found.clone());
    }
    anyhow::bail!("binary not found: {query}")
}

fn function_at(functions: &[(u64, u64, String)], address: u64) -> Option<&(u64, u64, String)> {
    let index = functions.partition_point(|(start, _, _)| *start <= address);
    if index == 0 {
        return None;
    }
    let candidate = &functions[index - 1];
    (address < candidate.0.saturating_add(candidate.1)).then_some(candidate)
}

fn build_features(ws: &Workspace, binary_id: &str) -> Result<Vec<FunctionFeatures>> {
    let locators = ws
        .list_binary_function_locators(binary_id)?
        .into_iter()
        .take(MAX_MATCH_FUNCTIONS)
        .collect::<Vec<_>>();
    let references = ws.list_binary_references(binary_id)?;
    let mut by_caller: BTreeMap<u64, Vec<&Reference>> = BTreeMap::new();
    for reference in &references {
        if matches!(
            reference.kind,
            ReferenceKind::Call | ReferenceKind::IndirectCall | ReferenceKind::StringRef
        ) {
            by_caller.entry(reference.from).or_default().push(reference);
        }
    }
    let mut features = Vec::with_capacity(locators.len());
    for (start, size, name) in &locators {
        let function = FunctionFeatures {
            name: name.clone(),
            address: *start,
            size: *size,
            ..Default::default()
        };
        let end = start.saturating_add(*size);
        let mut current = function;
        for (_site, refs) in by_caller.range(*start..end) {
            for reference in refs {
                match reference.kind {
                    ReferenceKind::Call | ReferenceKind::IndirectCall => {
                        current.call_site_count += 1;
                        if let Some(callee) = function_at(&locators, reference.to) {
                            current.callees.insert(callee.2.clone());
                        }
                    }
                    ReferenceKind::StringRef => current.string_ref_count += 1,
                    _ => {}
                }
            }
        }
        features.push(current);
    }
    Ok(features)
}

fn normalized_name(name: &str) -> &str {
    name.trim_start_matches('_')
}

fn jaccard(left: &BTreeSet<String>, right: &BTreeSet<String>) -> f64 {
    if left.is_empty() && right.is_empty() {
        return 1.0;
    }
    let intersection = left.intersection(right).count() as f64;
    let union = left.union(right).count() as f64;
    if union == 0.0 {
        0.0
    } else {
        intersection / union
    }
}

fn similarity(left: &FunctionFeatures, right: &FunctionFeatures) -> f64 {
    let mut score = 0.0;
    if left.name == right.name {
        score += 0.5;
    } else if !normalized_name(&left.name).is_empty()
        && normalized_name(&left.name) == normalized_name(&right.name)
    {
        score += 0.35;
    }
    let max_size = left.size.max(right.size).max(1) as f64;
    let min_size = left.size.min(right.size) as f64;
    score += 0.2 * (min_size / max_size);
    score += 0.2 * jaccard(&left.callees, &right.callees);
    if left.string_ref_count == right.string_ref_count {
        score += 0.1;
    } else if left.string_ref_count > 0 && right.string_ref_count > 0 {
        score += 0.05;
    }
    if left.address == right.address {
        score += 0.05;
    }
    score.clamp(0.0, 1.0)
}

fn unchanged(left: &FunctionFeatures, right: &FunctionFeatures) -> bool {
    left.name == right.name
        && left.size == right.size
        && left.callees == right.callees
        && left.string_ref_count == right.string_ref_count
        && left.call_site_count == right.call_site_count
}

pub(crate) fn patch_diff(ws: &Workspace, arguments: &Value) -> Result<Value> {
    let old_query = arguments
        .get("old")
        .and_then(|value| value.as_str())
        .context("patch_diff requires `old` binary id or path")?;
    let new_query = arguments
        .get("new")
        .and_then(|value| value.as_str())
        .context("patch_diff requires `new` binary id or path")?;
    let threshold = arguments
        .get("threshold")
        .and_then(|value| value.as_f64())
        .unwrap_or(0.45)
        .clamp(0.0, 1.0);
    let output_limit = arguments
        .get("limit")
        .and_then(|value| value.as_u64())
        .unwrap_or(200)
        .clamp(1, 2000) as usize;
    let old_binary = resolve_binary(ws, old_query)?;
    let new_binary = resolve_binary(ws, new_query)?;
    let old_functions = build_features(ws, &old_binary.id)?;
    let new_functions = build_features(ws, &new_binary.id)?;
    if old_functions.is_empty() || new_functions.is_empty() {
        anyhow::bail!(
            "patch_diff requires analyzed functions on both sides (old={}, new={})",
            old_functions.len(),
            new_functions.len()
        );
    }

    let mut new_by_name: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (index, function) in new_functions.iter().enumerate() {
        new_by_name
            .entry(function.name.clone())
            .or_default()
            .push(index);
    }

    let mut matched_new = vec![false; new_functions.len()];
    let mut matches = Vec::new();
    let mut unmatched_old = Vec::new();
    for old in &old_functions {
        let mut best: Option<(usize, f64)> = None;
        if let Some(candidates) = new_by_name.get(&old.name) {
            for index in candidates {
                if matched_new[*index] {
                    continue;
                }
                let score = similarity(old, &new_functions[*index]);
                if best.is_none_or(|(_, current)| score > current) {
                    best = Some((*index, score));
                }
            }
        }
        if best.is_none_or(|(_, score)| score < threshold) {
            for (index, new) in new_functions.iter().enumerate() {
                if matched_new[index] {
                    continue;
                }
                if new.size.abs_diff(old.size) > old.size.max(new.size) {
                    continue;
                }
                let score = similarity(old, new);
                if score >= threshold && best.is_none_or(|(_, current)| score > current) {
                    best = Some((index, score));
                }
            }
        }
        if let Some((index, score)) = best.filter(|(_, score)| *score >= threshold) {
            matched_new[index] = true;
            let new = &new_functions[index];
            matches.push(json!({
                "classification": if unchanged(old, new) { "unchanged" } else { "modified" },
                "score": score,
                "old": {
                    "name": old.name,
                    "address": old.address,
                    "size": old.size,
                    "callees": old.callees.iter().collect::<Vec<_>>(),
                    "string_ref_count": old.string_ref_count,
                    "call_site_count": old.call_site_count,
                },
                "new": {
                    "name": new.name,
                    "address": new.address,
                    "size": new.size,
                    "callees": new.callees.iter().collect::<Vec<_>>(),
                    "string_ref_count": new.string_ref_count,
                    "call_site_count": new.call_site_count,
                },
            }));
        } else {
            unmatched_old.push(old);
        }
    }
    let added = new_functions
        .iter()
        .enumerate()
        .filter(|(index, _)| !matched_new[*index])
        .map(|(_, function)| function)
        .collect::<Vec<_>>();
    matches.sort_by(|left, right| {
        let left_modified = left["classification"].as_str() == Some("modified");
        let right_modified = right["classification"].as_str() == Some("modified");
        right_modified
            .cmp(&left_modified)
            .then_with(|| {
                right["score"]
                    .as_f64()
                    .unwrap_or(0.0)
                    .total_cmp(&left["score"].as_f64().unwrap_or(0.0))
            })
            .then_with(|| {
                left["old"]["address"]
                    .as_u64()
                    .unwrap_or(0)
                    .cmp(&right["old"]["address"].as_u64().unwrap_or(0))
            })
    });
    let modified_count = matches
        .iter()
        .filter(|value| value["classification"] == "modified")
        .count();
    let unchanged_count = matches.len().saturating_sub(modified_count);
    let total_matches = matches.len();
    let total_added = added.len();
    let total_removed = unmatched_old.len();
    matches.truncate(output_limit);
    let added_limited = added
        .into_iter()
        .take(output_limit)
        .map(|function| {
            json!({
                "name": function.name,
                "address": function.address,
                "size": function.size,
            })
        })
        .collect::<Vec<_>>();
    let removed_limited = unmatched_old
        .into_iter()
        .take(output_limit)
        .map(|function| {
            json!({
                "name": function.name,
                "address": function.address,
                "size": function.size,
            })
        })
        .collect::<Vec<_>>();
    Ok(json!({
        "old_binary": {"id": old_binary.id, "path": old_binary.path},
        "new_binary": {"id": new_binary.id, "path": new_binary.path},
        "threshold": threshold,
        "summary": {
            "old_functions": old_functions.len(),
            "new_functions": new_functions.len(),
            "matched": total_matches,
            "unchanged": unchanged_count,
            "modified": modified_count,
            "added": total_added,
            "removed": total_removed,
        },
        "matches": matches,
        "added": added_limited,
        "removed": removed_limited,
        "truncated": total_matches > output_limit || total_added > output_limit || total_removed > output_limit,
        "provenance": {
            "source": "patch_diff",
            "basis": "local function features: normalized name, size, internal callee set, string refs, call-site count",
            "warning": "similarity is a candidate-matching heuristic, not proof of semantic equivalence",
        }
    }))
}
