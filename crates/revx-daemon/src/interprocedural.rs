use anyhow::{Context, Result};
use revx_core::{CallEdge, Import, Reference, ReferenceKind};
use revx_workspace::Workspace;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

#[derive(Debug, Clone)]
struct FunctionLocator {
    address: u64,
    size: u64,
    name: String,
}

impl FunctionLocator {
    fn end(&self) -> u64 {
        self.address.saturating_add(self.size)
    }
}

fn function_locators(ws: &Workspace) -> Result<Vec<FunctionLocator>> {
    let mut locators = ws
        .list_functions()?
        .into_iter()
        .map(|function| FunctionLocator {
            address: function.address,
            size: function.size,
            name: function.name,
        })
        .collect::<Vec<_>>();
    locators.sort_by_key(|function| (function.address, function.size));
    Ok(locators)
}

fn function_at(locators: &[FunctionLocator], address: u64) -> Option<&FunctionLocator> {
    let index = locators.partition_point(|function| function.address <= address);
    if index == 0 {
        return None;
    }
    let candidate = &locators[index - 1];
    (address < candidate.end()).then_some(candidate)
}

fn imports_map(ws: &Workspace) -> Result<HashMap<u64, String>> {
    Ok(ws
        .search_imports_paged("", 5000, 0)?
        .into_iter()
        .filter_map(|import: Import| import.address.map(|address| (address, import.name)))
        .collect())
}

fn resolve_label(
    ws: &Workspace,
    locators: &[FunctionLocator],
    imports: &HashMap<u64, String>,
    address: u64,
) -> (String, String) {
    if let Some(function) = function_at(locators, address) {
        if function.address == address {
            return ("function".to_string(), function.name.clone());
        }
        return (
            "function_offset".to_string(),
            format!("{}+{:#x}", function.name, address - function.address),
        );
    }
    if let Some(name) = imports.get(&address) {
        return ("import".to_string(), name.clone());
    }
    if let Ok(Some(string)) = ws.lookup_string_at(address) {
        let preview = string.value.chars().take(120).collect::<String>();
        return ("string".to_string(), format!("{preview:?}"));
    }
    ("data".to_string(), format!("{address:#x}"))
}

fn is_call_kind(kind: ReferenceKind) -> bool {
    matches!(kind, ReferenceKind::Call | ReferenceKind::IndirectCall)
}

fn build_edges(
    references: &[Reference],
    locators: &[FunctionLocator],
    imports: &HashMap<u64, String>,
) -> Vec<CallEdge> {
    let mut edges = Vec::new();
    for reference in references
        .iter()
        .filter(|reference| is_call_kind(reference.kind))
    {
        let Some(caller) = function_at(locators, reference.from) else {
            continue;
        };
        let callee = function_at(locators, reference.to);
        let callee_name = callee
            .map(|function| function.name.clone())
            .or_else(|| imports.get(&reference.to).cloned());
        edges.push(CallEdge {
            caller_name: caller.name.clone(),
            caller_address: caller.address,
            callee_name,
            callee_address: reference.to,
            kind: reference.kind.as_str().to_string(),
        });
    }
    edges.sort_by_key(|edge| (edge.caller_address, edge.callee_address));
    edges
}

fn call_instruction_text(functions: &[revx_core::Function], site: u64) -> Option<String> {
    let function = functions.iter().find(|function| {
        site >= function.address && site < function.address.saturating_add(function.size)
    })?;
    function
        .blocks
        .iter()
        .flat_map(|block| block.instructions.iter())
        .find(|instruction| instruction.address == site)
        .map(|instruction| instruction.text.to_string())
}

fn address_taken_functions(
    references: &[Reference],
    locators: &[FunctionLocator],
) -> BTreeMap<u64, String> {
    let mut targets = BTreeMap::new();
    for reference in references {
        if matches!(
            reference.kind,
            ReferenceKind::IndirectCodePtr | ReferenceKind::DataRef | ReferenceKind::Data
        ) && let Some(function) = function_at(locators, reference.to)
        {
            targets.insert(function.address, function.name.clone());
        }
    }
    targets
}

fn indirect_call_sites(
    ws: &Workspace,
    function: Option<&FunctionLocator>,
    references: &[Reference],
    locators: &[FunctionLocator],
    imports: &HashMap<u64, String>,
    functions: &[revx_core::Function],
) -> Vec<Value> {
    let address_taken = address_taken_functions(references, locators);
    let mut sites = Vec::new();
    for reference in references
        .iter()
        .filter(|reference| reference.kind == ReferenceKind::IndirectCall)
    {
        let Some(caller) = function_at(locators, reference.from) else {
            continue;
        };
        if let Some(filter) = function
            && caller.address != filter.address
        {
            continue;
        }
        let mut candidates = Vec::new();
        let mut status = "unresolved".to_string();
        let mut source = "none".to_string();
        if reference.to != 0 {
            let (kind, name) = resolve_label(ws, locators, imports, reference.to);
            if kind == "function" || kind == "import" {
                candidates.push(json!({"address": reference.to, "name": name, "kind": kind}));
                status = "resolved".to_string();
                source = "resolved_reference".to_string();
            }
        }
        if candidates.is_empty() && !address_taken.is_empty() && address_taken.len() <= 64 {
            for (address, name) in &address_taken {
                candidates.push(json!({"address": address, "name": name, "kind": "function"}));
            }
            status = "candidate_set".to_string();
            source = "address_taken_overapprox".to_string();
        }
        sites.push(json!({
            "site": reference.from,
            "caller": caller.name,
            "caller_address": caller.address,
            "instruction": call_instruction_text(functions, reference.from),
            "status": status,
            "candidate_source": source,
            "candidates": candidates,
        }));
    }
    sites
}

pub(crate) fn function_summary(ws: &Workspace, arguments: &Value) -> Result<Value> {
    let query = arguments
        .get("query")
        .and_then(|value| value.as_str())
        .context("function_summary requires `query`")?;
    let functions = ws.list_functions()?;
    let locators = function_locators(ws)?;
    let imports = imports_map(ws)?;
    let references = ws.list_references()?;
    let function = ws.resolve_function(query)?.context("function not found")?;
    let edges = build_edges(&references, &locators, &imports);
    let calls = edges
        .iter()
        .filter(|edge| edge.caller_address == function.address)
        .map(|edge| {
            json!({
                "callee_name": edge.callee_name,
                "callee_address": edge.callee_address,
                "kind": edge.kind,
            })
        })
        .collect::<Vec<_>>();
    let callers = edges
        .iter()
        .filter(|edge| {
            edge.callee_name
                .as_deref()
                .is_some_and(|name| name == function.name)
                || (edge.callee_address >= function.address
                    && edge.callee_address < function.address.saturating_add(function.size))
        })
        .map(|edge| {
            json!({
                "caller_name": edge.caller_name,
                "caller_address": edge.caller_address,
                "site": edge.callee_address,
                "kind": edge.kind,
            })
        })
        .collect::<Vec<_>>();
    let end = function.address.saturating_add(function.size);
    let string_refs = references
        .iter()
        .filter(|reference| {
            reference.kind == ReferenceKind::StringRef
                && reference.from >= function.address
                && reference.from < end
        })
        .filter_map(|reference| {
            ws.lookup_string_at(reference.to)
                .ok()
                .flatten()
                .map(|string| {
                    json!({
                        "address": string.address,
                        "value": string.value.chars().take(200).collect::<String>(),
                        "xref_site": reference.from,
                    })
                })
        })
        .collect::<Vec<_>>();
    let indirect = indirect_call_sites(
        ws,
        Some(&FunctionLocator {
            address: function.address,
            size: function.size,
            name: function.name.clone(),
        }),
        &references,
        &locators,
        &imports,
        &functions,
    );
    let unresolved_indirect = indirect
        .iter()
        .filter(|site| site["status"] == "unresolved")
        .count();
    let callee_count = calls
        .iter()
        .filter(|call| call["kind"].as_str() == Some("call"))
        .count();
    Ok(json!({
        "function": {
            "name": function.name,
            "address": function.address,
            "size": function.size,
            "argument_count": function.arguments.len(),
            "local_count": function.locals.len(),
            "frame_size": function.stack_summary.as_ref().and_then(|summary| summary.frame_size),
            "calling_convention": function.stack_summary.as_ref().and_then(|summary| summary.calling_convention.clone()),
            "return_type": function.stack_summary.as_ref().and_then(|summary| summary.return_type.clone()),
        },
        "summary": {
            "callee_count": callee_count,
            "call_site_count": calls.len(),
            "caller_count": callers.len(),
            "indirect_call_count": indirect.len(),
            "unresolved_indirect_count": unresolved_indirect,
            "has_indirect_calls": !indirect.is_empty(),
            "has_unresolved_calls": unresolved_indirect > 0,
            "string_ref_count": string_refs.len(),
            "may_call_external": calls.iter().any(|call| call["callee_name"].is_string() && call["callee_address"].as_u64().is_some_and(|address| function_at(&locators, address).is_none())),
        },
        "calls": calls,
        "callers": callers,
        "indirect_call_sites": indirect,
        "string_refs": string_refs,
        "provenance": {
            "source": "interprocedural_summary",
            "basis": "code_references + function range table + imports + string table",
        }
    }))
}

pub(crate) fn call_targets(ws: &Workspace, arguments: &Value) -> Result<Value> {
    let query = arguments.get("query").and_then(|value| value.as_str());
    let functions = ws.list_functions()?;
    let locators = function_locators(ws)?;
    let imports = imports_map(ws)?;
    let references = ws.list_references()?;
    let filter = if let Some(query) = query {
        Some(ws.resolve_function(query)?.context("function not found")?)
    } else {
        None
    };
    let filter_locator = filter.as_ref().map(|function| FunctionLocator {
        address: function.address,
        size: function.size,
        name: function.name.clone(),
    });
    let sites = indirect_call_sites(
        ws,
        filter_locator.as_ref(),
        &references,
        &locators,
        &imports,
        &functions,
    );
    let unresolved = sites
        .iter()
        .filter(|site| site["status"] == "unresolved")
        .count();
    Ok(json!({
        "query": query,
        "indirect_call_sites": sites,
        "site_count": sites.len(),
        "unresolved_count": unresolved,
        "precision_note": "resolved candidates come from analyzer-resolved references; unresolved sites use a bounded address-taken function over-approximation and are marked candidate_set",
    }))
}

pub(crate) fn dataflow_slice(ws: &Workspace, arguments: &Value) -> Result<Value> {
    let mut start = arguments.get("address").and_then(|value| value.as_u64());
    if start.is_none()
        && let Some(query) = arguments.get("query").and_then(|value| value.as_str())
    {
        if let Some(function) = ws.resolve_function(query)? {
            start = Some(function.address);
        } else if let Some(address) = revx_core::parse_address(query) {
            start = Some(address);
        } else if let Ok(strings) = ws.search_strings_paged(query, 1, 0)
            && let Some(string) = strings.first()
        {
            start = string.address;
        }
    }
    let start = start.context("dataflow_slice requires resolvable `address` or `query`")?;
    let direction = arguments
        .get("direction")
        .and_then(|value| value.as_str())
        .unwrap_or("backward");
    if !matches!(direction, "backward" | "forward") {
        anyhow::bail!("direction must be backward or forward");
    }
    let depth = arguments
        .get("depth")
        .and_then(|value| value.as_u64())
        .unwrap_or(2)
        .clamp(1, 4) as usize;
    let limit = arguments
        .get("limit")
        .and_then(|value| value.as_u64())
        .unwrap_or(80)
        .clamp(1, 300) as usize;
    let locators = function_locators(ws)?;
    let imports = imports_map(ws)?;
    let references = ws.list_references()?;
    let mut by_from: HashMap<u64, Vec<&Reference>> = HashMap::new();
    let mut by_to: HashMap<u64, Vec<&Reference>> = HashMap::new();
    for reference in &references {
        by_from.entry(reference.from).or_default().push(reference);
        by_to.entry(reference.to).or_default().push(reference);
    }
    let mut frontier = VecDeque::from([(start, 0usize)]);
    let mut seen = BTreeSet::from([start]);
    let mut node_addresses = BTreeSet::from([start]);
    let mut edges = Vec::new();
    let mut edge_keys = BTreeSet::new();
    let mut truncated = false;
    while let Some((address, current_depth)) = frontier.pop_front() {
        if current_depth >= depth {
            continue;
        }
        let related = if direction == "backward" {
            by_to.get(&address).cloned().unwrap_or_default()
        } else {
            by_from.get(&address).cloned().unwrap_or_default()
        };
        for reference in related {
            if edges.len() >= limit {
                truncated = true;
                break;
            }
            let next = if direction == "backward" {
                reference.from
            } else {
                reference.to
            };
            let edge_key = (reference.from, reference.to, reference.kind.as_str());
            if edge_keys.insert(edge_key) {
                let (from_kind, from_label) =
                    resolve_label(ws, &locators, &imports, reference.from);
                let (to_kind, to_label) = resolve_label(ws, &locators, &imports, reference.to);
                edges.push(json!({
                    "from": reference.from,
                    "to": reference.to,
                    "kind": reference.kind.as_str(),
                    "from_label": from_label,
                    "from_kind": from_kind,
                    "to_label": to_label,
                    "to_kind": to_kind,
                }));
            }
            node_addresses.insert(next);
            if seen.insert(next) {
                frontier.push_back((next, current_depth + 1));
            }
        }
        if truncated {
            break;
        }
    }
    let nodes = node_addresses
        .into_iter()
        .map(|address| {
            let (kind, label) = resolve_label(ws, &locators, &imports, address);
            json!({"address": address, "kind": kind, "label": label})
        })
        .collect::<Vec<_>>();
    Ok(json!({
        "start": start,
        "direction": direction,
        "max_depth": depth,
        "granularity": "interprocedural_reference_graph",
        "nodes": nodes,
        "edges": edges,
        "truncated": truncated,
        "provenance": {
            "source": "dataflow_slice",
            "basis": "static reference graph; no runtime taint claim",
        }
    }))
}

pub(crate) fn vtable_scan(ws: &Workspace, arguments: &Value) -> Result<Value> {
    let min_entries = arguments
        .get("min_entries")
        .and_then(|value| value.as_u64())
        .unwrap_or(2)
        .clamp(2, 64) as usize;
    let max_tables = arguments
        .get("limit")
        .and_then(|value| value.as_u64())
        .unwrap_or(64)
        .clamp(1, 256) as usize;
    let locators = function_locators(ws)?;
    let references = ws.list_references()?;
    let mut slots: BTreeMap<u64, (u64, String)> = BTreeMap::new();
    for reference in &references {
        if matches!(
            reference.kind,
            ReferenceKind::IndirectCodePtr | ReferenceKind::DataRef | ReferenceKind::Data
        ) && let Some(function) = function_at(&locators, reference.to)
        {
            slots.insert(reference.from, (reference.to, function.name.clone()));
        }
    }
    let mut tables = Vec::new();
    let mut current: Vec<(u64, u64, String)> = Vec::new();
    let flush = |current: &mut Vec<(u64, u64, String)>, tables: &mut Vec<Value>| {
        if current.len() >= min_entries {
            let base = current[0].0;
            let entries = current
                .iter()
                .map(|(slot, target, name)| {
                    json!({
                        "slot": slot,
                        "offset": slot.saturating_sub(base),
                        "target": target,
                        "function": name,
                    })
                })
                .collect::<Vec<_>>();
            tables.push(json!({
                "kind": "function_pointer_table",
                "base": base,
                "entry_count": current.len(),
                "stride": 8,
                "confidence": if current.len() >= 4 { "high" } else { "medium" },
                "entries": entries,
            }));
        }
        current.clear();
    };
    for (slot, (target, name)) in slots {
        let contiguous = current
            .last()
            .is_some_and(|(last_slot, _, _)| slot == last_slot.saturating_add(8));
        if !contiguous {
            flush(&mut current, &mut tables);
        }
        current.push((slot, target, name));
        if tables.len() >= max_tables {
            break;
        }
    }
    flush(&mut current, &mut tables);
    tables.truncate(max_tables);
    Ok(json!({
        "tables": tables,
        "table_count": tables.len(),
        "note": "contiguous 8-byte address-taken function pointers; structural vtable candidates, not proof of C++ virtual dispatch",
    }))
}
