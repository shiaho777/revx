use anyhow::{Context, Result};
use revx_core::{Architecture, Evidence, EvidenceProvenance, Function, Reference};
use revx_verify::TestVector;
use revx_workspace::Workspace;
use serde_json::Value;

pub(crate) fn verify(ws: &Workspace, arguments: &Value) -> Result<Value> {
    let query = arguments
        .get("query")
        .and_then(|value| value.as_str())
        .context("verify_function requires `query`")?;
    let function = ws
        .resolve_function(query)?
        .with_context(|| format!("function not found: {query}"))?;
    let binary_id = ws
        .function_binary_id(query)?
        .context("unable to resolve binary for function")?;
    let architecture = ws
        .binary_record_list()?
        .into_iter()
        .find(|binary| binary.id == binary_id)
        .map(|binary| binary.architecture)
        .context("binary record not found")?;
    let references = ws.list_binary_references(&binary_id)?;
    let vectors = arguments
        .get("vectors")
        .and_then(|value| value.as_array())
        .map(|items| {
            items
                .iter()
                .filter_map(|item| serde_json::from_value::<TestVector>(item.clone()).ok())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let max_steps = arguments
        .get("max_steps")
        .and_then(|value| value.as_u64())
        .unwrap_or(5_000)
        .clamp(16, 1_000_000) as usize;
    verify_resolved(
        ws,
        &function,
        &binary_id,
        architecture,
        &references,
        &vectors,
        max_steps,
    )
}

pub(crate) fn verify_resolved(
    ws: &Workspace,
    function: &Function,
    binary_id: &str,
    architecture: Architecture,
    references: &[Reference],
    vectors: &[TestVector],
    max_steps: usize,
) -> Result<Value> {
    let result =
        revx_verify::verify_function(architecture, function, references, vectors, max_steps);
    let mut value = serde_json::to_value(&result)?;
    value["binary_id"] = Value::String(binary_id.to_string());
    if result.status == "verified" || result.status == "mismatch" {
        let evidence_id = format!(
            "verification:{}:{:x}:{}",
            binary_id, function.address, result.status
        );
        let kind = if result.status == "mismatch" {
            "verification_contradiction"
        } else {
            "verification"
        };
        let summary = format!(
            "{} differential IR verification for {} across {} vector(s)",
            result.status, function.name, result.tested_vectors
        );
        let evidence = Evidence {
            id: evidence_id.clone(),
            subject: function.name.clone(),
            summary,
            kind: kind.to_string(),
            details: value.clone(),
            provenance: EvidenceProvenance {
                source: "differential_ir_verification".to_string(),
                binary_id: Some(binary_id.to_string()),
                function_address: Some(function.address),
                ..Default::default()
            },
        };
        ws.insert_evidence(evidence)?;
        value["evidence_id"] = Value::String(evidence_id);
    }
    Ok(value)
}
