use super::interprocedural;
use anyhow::{Context, Result};
use revx_workspace::Workspace;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct BackendInfo {
    pub id: String,
    pub kind: String,
    pub available: bool,
    pub version: Option<String>,
    pub description: String,
    pub origin: String,
}

pub(crate) trait BackendAdapter: Send + Sync {
    fn info(&self) -> BackendInfo;
    fn decompile(&self, ws: &Workspace, query: &str) -> Result<Value>;
}

pub(crate) struct NativeBackend;

impl BackendAdapter for NativeBackend {
    fn info(&self) -> BackendInfo {
        BackendInfo {
            id: "native".to_string(),
            kind: "builtin".to_string(),
            available: true,
            version: Some(env!("CARGO_PKG_VERSION").to_string()),
            description: "ReVX self-contained ARM64/x64 and DEX analysis pipeline".to_string(),
            origin: "native".to_string(),
        }
    }

    fn decompile(&self, ws: &Workspace, query: &str) -> Result<Value> {
        let function = ws
            .resolve_function(query)?
            .with_context(|| format!("function not found: {query}"))?;
        let summary = interprocedural::function_summary(ws, &json!({"query": query}))?;
        let pseudocode = function
            .pseudocode
            .as_ref()
            .map(|unit| unit.text.clone())
            .unwrap_or_default();
        Ok(json!({
            "backend": "native",
            "origin": "native",
            "query": query,
            "function": {
                "name": function.name,
                "address": function.address,
                "size": function.size,
            },
            "pseudocode": pseudocode,
            "pseudocode_bytes": pseudocode.len(),
            "summary": {
                "callee_count": summary["summary"]["callee_count"],
                "caller_count": summary["summary"]["caller_count"],
                "indirect_call_count": summary["summary"]["indirect_call_count"],
                "unresolved_indirect_count": summary["summary"]["unresolved_indirect_count"],
                "string_ref_count": summary["summary"]["string_ref_count"],
            },
        }))
    }
}

pub(crate) struct ExternalBackend {
    id: String,
    program: Option<PathBuf>,
    description: String,
}

impl ExternalBackend {
    pub(crate) fn new(id: &str, program: Option<PathBuf>, description: &str) -> Self {
        Self {
            id: id.to_string(),
            program,
            description: description.to_string(),
        }
    }

    pub(crate) fn from_env(id: &str, env_key: &str, description: &str) -> Self {
        let program = std::env::var_os(env_key)
            .map(PathBuf::from)
            .filter(|path| path.is_file());
        Self::new(id, program, description)
    }
}

impl BackendAdapter for ExternalBackend {
    fn info(&self) -> BackendInfo {
        BackendInfo {
            id: self.id.clone(),
            kind: "external_command".to_string(),
            available: self
                .program
                .as_ref()
                .is_some_and(|program| program.is_file()),
            version: None,
            description: self.description.clone(),
            origin: self.id.clone(),
        }
    }

    fn decompile(&self, ws: &Workspace, query: &str) -> Result<Value> {
        let program = self.program.as_ref().with_context(|| {
            format!(
                "backend {} is unavailable; configure its executable path",
                self.id
            )
        })?;
        let binary_path = ws
            .latest_survey()?
            .map(|survey| survey.binary.path)
            .unwrap_or_default();
        let output = Command::new(program)
            .arg("decompile")
            .arg(&binary_path)
            .arg(query)
            .output()
            .with_context(|| format!("spawn backend {}: {}", self.id, program.display()))?;
        if !output.status.success() {
            anyhow::bail!(
                "backend {} failed (status {}): {}",
                self.id,
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        let mut value: Value = serde_json::from_slice(&output.stdout)
            .with_context(|| format!("backend {} did not emit JSON", self.id))?;
        if !value.is_object() {
            anyhow::bail!("backend {} output must be a JSON object", self.id);
        }
        value["backend"] = Value::String(self.id.clone());
        value["origin"] = Value::String(self.id.clone());
        Ok(value)
    }
}

pub(crate) fn default_adapters() -> Vec<Box<dyn BackendAdapter>> {
    vec![
        Box::new(NativeBackend),
        Box::new(ExternalBackend::from_env(
            "ghidra",
            "REVX_GHIDRA_ADAPTER_BIN",
            "External Ghidra adapter using the decompile <binary_path> <query> JSON protocol",
        )),
        Box::new(ExternalBackend::from_env(
            "ida",
            "REVX_IDA_ADAPTER_BIN",
            "External IDA adapter using the decompile <binary_path> <query> JSON protocol",
        )),
        Box::new(ExternalBackend::from_env(
            "binaryninja",
            "REVX_BINJA_ADAPTER_BIN",
            "External Binary Ninja adapter using the decompile <binary_path> <query> JSON protocol",
        )),
    ]
}

pub(crate) fn list(adapters: &[Box<dyn BackendAdapter>]) -> Value {
    json!({
        "backends": adapters.iter().map(|adapter| adapter.info()).collect::<Vec<_>>(),
        "protocol": "external adapters are invoked as: <program> decompile <binary_path> <query> and must print one JSON object",
    })
}

pub(crate) fn decompile(
    ws: &Workspace,
    arguments: &Value,
    adapters: &[Box<dyn BackendAdapter>],
) -> Result<Value> {
    let backend_id = arguments
        .get("backend")
        .and_then(|value| value.as_str())
        .unwrap_or("native");
    let query = arguments
        .get("query")
        .and_then(|value| value.as_str())
        .context("backend_decompile requires `query`")?;
    let adapter = adapters
        .iter()
        .find(|adapter| adapter.info().id == backend_id)
        .with_context(|| format!("unknown backend: {backend_id}"))?;
    let info = adapter.info();
    if !info.available {
        anyhow::bail!("backend {} is unavailable", backend_id);
    }
    adapter.decompile(ws, query)
}

pub(crate) fn compare(
    ws: &Workspace,
    arguments: &Value,
    adapters: &[Box<dyn BackendAdapter>],
) -> Result<Value> {
    let query = arguments
        .get("query")
        .and_then(|value| value.as_str())
        .context("backend_compare requires `query`")?;
    let selected = arguments
        .get("backends")
        .and_then(|value| value.as_array())
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_str().map(str::to_string))
                .collect::<Vec<_>>()
        });
    let mut results = Vec::new();
    let mut errors = Vec::new();
    for adapter in adapters {
        let info = adapter.info();
        if let Some(selected) = &selected
            && !selected.iter().any(|id| id == &info.id)
        {
            continue;
        }
        if !info.available {
            continue;
        }
        match adapter.decompile(ws, query) {
            Ok(value) => results.push(json!({
                "backend": info.id,
                "origin": info.origin,
                "result": value,
            })),
            Err(error) => errors.push(json!({
                "backend": info.id,
                "error": format!("{error:#}"),
            })),
        }
    }
    let mut agreements = Vec::new();
    let mut disagreements = Vec::new();
    if results.len() >= 2 {
        let base = &results[0]["result"];
        for other in &results[1..] {
            let other_result = &other["result"];
            let base_text = base["pseudocode"].as_str().unwrap_or("").trim();
            let other_text = other_result["pseudocode"].as_str().unwrap_or("").trim();
            let pseudocode_equal = base_text == other_text;
            agreements.push(json!({
                "field": "pseudocode_text",
                "backends": [results[0]["backend"], other["backend"]],
                "agree": pseudocode_equal,
            }));
            if !pseudocode_equal {
                disagreements.push(json!({
                    "field": "pseudocode_text",
                    "backends": [results[0]["backend"], other["backend"]],
                    "reason": "normalized pseudocode text differs",
                }));
            }
            for field in [
                "callee_count",
                "caller_count",
                "indirect_call_count",
                "unresolved_indirect_count",
            ] {
                let left = base["summary"].get(field);
                let right = other_result["summary"].get(field);
                if let (Some(left), Some(right)) = (left, right) {
                    let same = left == right;
                    agreements.push(json!({
                        "field": field,
                        "backends": [results[0]["backend"], other["backend"]],
                        "agree": same,
                        "values": [left, right],
                    }));
                    if !same {
                        disagreements.push(json!({
                            "field": field,
                            "backends": [results[0]["backend"], other["backend"]],
                            "values": [left, right],
                        }));
                    }
                }
            }
        }
    }
    let status = if results.len() < 2 {
        "single_backend"
    } else if agreements.is_empty() {
        "insufficient"
    } else if disagreements.is_empty() {
        "agree"
    } else {
        "disagree"
    };
    Ok(json!({
        "query": query,
        "status": status,
        "backends": results,
        "errors": errors,
        "agreements": agreements,
        "disagreements": disagreements,
        "provenance": {
            "source": "backend_compare",
            "origin_rule": "each backend result carries a distinct origin; agreement is recorded per field, disagreements are not auto-resolved",
        }
    }))
}
