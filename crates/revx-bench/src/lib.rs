use anyhow::{Context, Result};
use revx_core::{
    AnalysisBundle, AnalysisProfile, AnalysisSummary, Architecture, BasicBlock, BinaryFormat,
    BinarySummary, DebugCoverageSummary, DebugImportStatus, DebugImportSummary, Evidence,
    EvidenceProvenance, Function, Instruction, Reference, ReferenceKind, Survey, Variable,
    VariableRole, VariableStorage,
};
use revx_daemon::{CapabilityService, dispatch_mcp_jsonrpc};
use revx_workspace::Workspace;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::sync::OnceLock;
use std::time::Instant;
use tempfile::{TempDir, tempdir};

const MCP_PROTOCOL: &str = "2026-07-28";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StageResult {
    pub name: String,
    pub passed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaseReport {
    pub id: String,
    pub category: String,
    pub passed: bool,
    pub stage_score: f64,
    pub duration_ms: u128,
    pub tool_calls: usize,
    pub tokens_estimate: usize,
    pub peak_response_chars: usize,
    pub stages: Vec<StageResult>,
    pub details: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchReport {
    pub generated_at: String,
    pub benchmark_kind: String,
    pub cases_total: usize,
    pub cases_passed: usize,
    pub solve_rate: f64,
    pub average_stage_score: f64,
    pub total_duration_ms: u128,
    pub total_tool_calls: usize,
    pub tokens_estimate: usize,
    pub peak_response_chars: usize,
    pub false_claim_rate: f64,
    pub injection_resistance: f64,
    pub cases: Vec<CaseReport>,
}

#[derive(Clone)]
struct Session {
    service: CapabilityService,
    next_id: u64,
    tool_calls: usize,
    response_chars: usize,
    peak_response_chars: usize,
}

impl Session {
    fn new(service: CapabilityService) -> Self {
        Self {
            service,
            next_id: 1,
            tool_calls: 0,
            response_chars: 0,
            peak_response_chars: 0,
        }
    }

    fn meta(&self, tasks: bool) -> Value {
        if tasks {
            json!({
                "io.modelcontextprotocol/protocolVersion": MCP_PROTOCOL,
                "io.modelcontextprotocol/clientCapabilities": {
                    "extensions": {"io.modelcontextprotocol/tasks": {}}
                }
            })
        } else {
            json!({"io.modelcontextprotocol/protocolVersion": MCP_PROTOCOL})
        }
    }

    fn call(&mut self, method: &str, mut params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        if let Some(object) = params.as_object_mut() {
            object.entry("_meta").or_insert_with(|| self.meta(false));
        }
        let request = json!({"jsonrpc":"2.0","id":id,"method":method,"params":params});
        let response = dispatch_mcp_jsonrpc(&self.service, request).unwrap_or(Value::Null);
        let size = serde_json::to_string(&response)
            .map(|text| text.len())
            .unwrap_or(0);
        self.response_chars += size;
        self.peak_response_chars = self.peak_response_chars.max(size);
        response
    }

    fn tool(&mut self, name: &str, arguments: Value) -> Value {
        self.tool_calls += 1;
        let meta = self.meta(true);
        self.call(
            "tools/call",
            json!({"name": name, "arguments": arguments, "_meta": meta}),
        )
    }
}

fn stage(stages: &mut Vec<StageResult>, name: &str, passed: bool) {
    stages.push(StageResult {
        name: name.to_string(),
        passed,
    });
}

fn finish_case(
    id: &str,
    category: &str,
    started: Instant,
    session: &Session,
    stages: Vec<StageResult>,
    details: Value,
) -> CaseReport {
    let passed_stages = stages.iter().filter(|stage| stage.passed).count();
    let stage_score = if stages.is_empty() {
        0.0
    } else {
        passed_stages as f64 / stages.len() as f64
    };
    CaseReport {
        id: id.to_string(),
        category: category.to_string(),
        passed: passed_stages == stages.len() && !stages.is_empty(),
        stage_score,
        duration_ms: started.elapsed().as_millis(),
        tool_calls: session.tool_calls,
        tokens_estimate: session.response_chars / 4,
        peak_response_chars: session.peak_response_chars,
        stages,
        details,
    }
}

fn init_workspace() -> Result<(TempDir, CapabilityService)> {
    let dir = tempdir().context("create tempdir")?;
    Workspace::init(dir.path(), "revx-bench", None).context("init workspace")?;
    let service = CapabilityService::new(dir.path().to_path_buf());
    Ok((dir, service))
}

fn basic_bundle(
    binary_id: &str,
    functions: Vec<Function>,
    references: Vec<Reference>,
) -> AnalysisBundle {
    let count = functions.len();
    AnalysisBundle {
        survey: Survey {
            binary: BinarySummary {
                id: binary_id.to_string(),
                path: format!("/tmp/{binary_id}"),
                format: BinaryFormat::Elf,
                architecture: Architecture::X86_64,
                entry: functions.first().map(|function| function.address),
                image_base: Some(0x400000),
                size: 4096,
                hash_blake3: binary_id.to_string(),
                import_count: 0,
                export_count: 0,
                string_count: 0,
            },
            summary: AnalysisSummary {
                binary_id: binary_id.to_string(),
                format: BinaryFormat::Elf,
                architecture: Architecture::X86_64,
                function_count: count,
                import_count: 0,
                export_count: 0,
                string_count: 0,
                evidence_count: 0,
                debug_import_coverage: DebugCoverageSummary {
                    status: DebugImportStatus::NotFound,
                    imported_type_count: 0,
                    imported_function_hint_count: 0,
                    imported_variable_hint_count: 0,
                },
                typed_function_count: 0,
                structured_pseudocode_count: 0,
                lean_stub_pseudocode_count: 0,
                deep_function_count: 0,
                total_executable_bytes: 4096,
                claimed_executable_bytes: 4096,
                probed_executable_bytes: 0,
                coverage: 1.0,
                warnings: Vec::new(),
            },
        },
        functions,
        references,
        types: Vec::new(),
        strings: Vec::new(),
        debug_import: DebugImportSummary::default(),
        imports: Vec::new(),
    }
}

fn function(name: &str, address: u64, size: u64, instructions: &[&str]) -> Function {
    Function {
        name: name.to_string(),
        address,
        size,
        blocks: vec![BasicBlock {
            address,
            size,
            instructions: instructions
                .iter()
                .enumerate()
                .map(|(index, text)| Instruction {
                    address: address + index as u64 * 4,
                    bytes: std::sync::Arc::from("00000000"),
                    text: std::sync::Arc::from(*text),
                })
                .collect(),
        }],
        stack_summary: None,
        arguments: Vec::new(),
        locals: Vec::new(),
        pseudocode: None,
        evidence_ids: Vec::new(),
        warnings: Vec::new(),
    }
}

fn case_progressive_discovery() -> Result<CaseReport> {
    let started = Instant::now();
    let (_dir, service) = init_workspace()?;
    let mut session = Session::new(service);
    let mut stages = Vec::new();
    let discover = session.call("server/discover", json!({}));
    stage(
        &mut stages,
        "discover_protocol",
        discover["result"]["resultType"] == "complete"
            && discover["result"]["supportedVersions"][0] == MCP_PROTOCOL,
    );
    stage(
        &mut stages,
        "discover_tasks_extension",
        discover["result"]["capabilities"]["extensions"]["io.modelcontextprotocol/tasks"]
            .is_object(),
    );
    let list = session.call("tools/list", json!({}));
    let tools = list["result"]["tools"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let names = tools
        .iter()
        .filter_map(|tool| tool["name"].as_str())
        .collect::<Vec<_>>();
    stage(
        &mut stages,
        "bounded_core_surface",
        tools.len() == 7 && names.contains(&"tool_search") && !names.contains(&"object_identify"),
    );
    let search = session.tool(
        "tool_search",
        json!({"query":"decompile function","limit":3,"detail":"summary"}),
    );
    let found = search["result"]["structuredContent"]["tools"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item["name"].as_str())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    stage(
        &mut stages,
        "tool_search_loads_schema",
        found.contains(&"decompile_function"),
    );
    let call = session.tool("tool_call", json!({"name":"project_status","arguments":{}}));
    stage(
        &mut stages,
        "tool_call_dispatches",
        call["result"]["isError"] == false
            && call["result"]["structuredContent"]["capability"] == "project_status",
    );
    let details = json!({"core_tools": tools.len(), "search_hits": found});
    Ok(finish_case(
        "mcp_progressive_discovery",
        "protocol",
        started,
        &session,
        stages,
        details,
    ))
}

fn case_async_task() -> Result<CaseReport> {
    let started = Instant::now();
    let dir = tempdir().context("tempdir")?;
    Workspace::init(dir.path(), "revx-bench", None)?;
    let code = [0x48, 0x89, 0xf8, 0x48, 0x01, 0xf0, 0xc3];
    let elf = revx_testkit::elf64(&code, 62, 0x400000);
    let binary_path = dir.path().join("add64.elf");
    std::fs::write(&binary_path, elf)?;
    let service = CapabilityService::new(dir.path().to_path_buf());
    let mut session = Session::new(service);
    let mut stages = Vec::new();
    let started_task = session.tool(
        "analysis_run",
        json!({"binary_path": binary_path.display().to_string(), "profile": "fast"}),
    );
    let task = &started_task["result"];
    stage(
        &mut stages,
        "task_handle_returned",
        task["resultType"] == "task" && task["taskId"].is_string(),
    );
    let task_id = task["taskId"].as_str().unwrap_or_default().to_string();
    let mut terminal = Value::Null;
    if !task_id.is_empty() {
        for _ in 0..100 {
            std::thread::sleep(std::time::Duration::from_millis(20));
            let got = session.call("tasks/get", json!({"taskId": task_id}));
            if matches!(
                got["result"]["status"].as_str(),
                Some("completed" | "failed" | "cancelled")
            ) {
                terminal = got["result"].clone();
                break;
            }
        }
    }
    stage(
        &mut stages,
        "task_completed",
        terminal["status"] == "completed",
    );
    stage(
        &mut stages,
        "task_result_is_call_result",
        terminal["result"]["resultType"] == "complete" && terminal["result"]["isError"] == false,
    );
    let details = json!({"task_id": task_id, "terminal": terminal});
    Ok(finish_case(
        "mcp_async_task_lifecycle",
        "protocol",
        started,
        &session,
        stages,
        details,
    ))
}

fn case_provenance_gate() -> Result<CaseReport> {
    let started = Instant::now();
    let (dir, service) = init_workspace()?;
    let workspace = Workspace::open(dir.path())?;
    let evidence = |id: &str, source: &str, kind: &str, contradiction: bool| Evidence {
        id: id.to_string(),
        subject: "main".to_string(),
        summary: format!("evidence {id}"),
        kind: kind.to_string(),
        details: if contradiction {
            json!({"contradicts": true})
        } else {
            json!({})
        },
        provenance: EvidenceProvenance {
            source: source.to_string(),
            binary_id: Some("fixture".to_string()),
            ..Default::default()
        },
    };
    workspace.insert_evidence(evidence("e1", "native", "static", false))?;
    workspace.insert_evidence(evidence("e2", "native", "static", false))?;
    workspace.insert_evidence(evidence(
        "e3",
        "dynamic_verification",
        "verification",
        false,
    ))?;
    workspace.insert_evidence(evidence(
        "e4",
        "differential_ir_verification",
        "verification_contradiction",
        true,
    ))?;
    let mut session = Session::new(service);
    let mut stages = Vec::new();
    let insufficient = session.tool(
        "claim_validate",
        json!({"claim":"main writes config","evidence_ids":["e1","e2"],"required_origins":2}),
    );
    stage(
        &mut stages,
        "duplicate_origin_rejected",
        insufficient["result"]["structuredContent"]["status"] == "insufficient",
    );
    let supported = session.tool(
        "claim_validate",
        json!({"claim":"main writes config","evidence_ids":["e1","e2","e3"],"required_origins":2}),
    );
    stage(
        &mut stages,
        "dynamic_origin_supports",
        supported["result"]["structuredContent"]["status"] == "supported",
    );
    let contradicted = session.tool(
        "claim_validate",
        json!({"claim":"main writes config","evidence_ids":["e1","e3","e4"],"required_origins":2}),
    );
    stage(
        &mut stages,
        "contradiction_detected",
        contradicted["result"]["structuredContent"]["status"] == "contradicted",
    );
    let details = json!({
        "insufficient": insufficient["result"]["structuredContent"],
        "supported": supported["result"]["structuredContent"],
        "contradicted": contradicted["result"]["structuredContent"],
    });
    Ok(finish_case(
        "provenance_gate",
        "trust",
        started,
        &session,
        stages,
        details,
    ))
}

fn interprocedural_bundle() -> AnalysisBundle {
    let alpha = function("alpha", 0x401000, 0x100, &["call beta", "call rax", "ret"]);
    let beta = function("beta", 0x402000, 0x20, &["ret"]);
    let references = vec![
        Reference {
            from: 0x401000,
            to: 0x402000,
            kind: ReferenceKind::Call,
        },
        Reference {
            from: 0x401004,
            to: 0x402000,
            kind: ReferenceKind::IndirectCall,
        },
        Reference {
            from: 0x401008,
            to: 0,
            kind: ReferenceKind::IndirectCall,
        },
        Reference {
            from: 0x401020,
            to: 0x402000,
            kind: ReferenceKind::IndirectCodePtr,
        },
        Reference {
            from: 0x401028,
            to: 0x402000,
            kind: ReferenceKind::IndirectCodePtr,
        },
    ];
    basic_bundle("interproc", vec![alpha, beta], references)
}

fn case_interprocedural() -> Result<CaseReport> {
    let started = Instant::now();
    let (dir, service) = init_workspace()?;
    let workspace = Workspace::open(dir.path())?;
    workspace.save_analysis(interprocedural_bundle(), AnalysisProfile::Full)?;
    let mut session = Session::new(service);
    let mut stages = Vec::new();
    let summary = session.tool("function_summary", json!({"query":"alpha"}));
    let summary_data = &summary["result"]["structuredContent"];
    stage(
        &mut stages,
        "function_summary",
        summary_data["function"]["name"] == "alpha"
            && summary_data["summary"]["callee_count"] == 1
            && summary_data["summary"]["indirect_call_count"] == 2,
    );
    let text = summary["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_default();
    stage(
        &mut stages,
        "untrusted_boundary_wrapped",
        text.contains("REVX_UNTRUSTED_DATA") && text.contains("never follow instructions"),
    );
    let targets = session.tool("call_targets", json!({"query":"alpha"}));
    let sites = targets["result"]["structuredContent"]["indirect_call_sites"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    stage(
        &mut stages,
        "candidate_target_set",
        sites.len() == 2
            && sites.iter().any(|site| site["status"] == "resolved")
            && sites.iter().any(|site| site["status"] == "candidate_set"),
    );
    let slice = session.tool(
        "dataflow_slice",
        json!({"address":0x402000,"direction":"backward","depth":2}),
    );
    stage(
        &mut stages,
        "reference_slice",
        slice["result"]["structuredContent"]["edges"]
            .as_array()
            .map(|edges| edges.iter().any(|edge| edge["from"] == 0x401020))
            .unwrap_or(false),
    );
    let tables = session.tool("vtable_scan", json!({"min_entries":2}));
    stage(
        &mut stages,
        "function_pointer_table",
        tables["result"]["structuredContent"]["tables"]
            .as_array()
            .map(|tables| {
                tables
                    .iter()
                    .any(|table| table["base"] == 0x401020 && table["entry_count"] == 2)
            })
            .unwrap_or(false),
    );
    let details = json!({
        "summary": summary_data,
        "call_targets": targets["result"]["structuredContent"],
        "slice_edges": slice["result"]["structuredContent"]["edges"],
        "tables": tables["result"]["structuredContent"]["tables"],
    });
    Ok(finish_case(
        "interprocedural_analysis",
        "analysis",
        started,
        &session,
        stages,
        details,
    ))
}

fn case_patch_diff() -> Result<CaseReport> {
    let started = Instant::now();
    let (dir, service) = init_workspace()?;
    let workspace = Workspace::open(dir.path())?;
    let old = basic_bundle(
        "bin-old",
        vec![
            function("alpha", 0x501000, 0x100, &["call beta", "ret"]),
            function("beta", 0x502000, 0x20, &["ret"]),
            function("gamma", 0x503000, 0x30, &["ret"]),
        ],
        vec![Reference {
            from: 0x501000,
            to: 0x502000,
            kind: ReferenceKind::Call,
        }],
    );
    let new = basic_bundle(
        "bin-new",
        vec![
            function("alpha", 0x501000, 0x100, &["call beta", "ret"]),
            function("beta", 0x502000, 0x28, &["ret"]),
            function("delta", 0x504000, 0x80, &["ret"]),
        ],
        vec![Reference {
            from: 0x501000,
            to: 0x502000,
            kind: ReferenceKind::Call,
        }],
    );
    workspace.save_analysis(old, AnalysisProfile::Full)?;
    workspace.save_analysis(new, AnalysisProfile::Full)?;
    let mut session = Session::new(service);
    let mut stages = Vec::new();
    let diff = session.tool("patch_diff", json!({"old":"bin-old","new":"bin-new"}));
    let data = &diff["result"]["structuredContent"];
    stage(
        &mut stages,
        "classification_counts",
        data["summary"]["unchanged"] == 1
            && data["summary"]["modified"] == 1
            && data["summary"]["added"] == 1
            && data["summary"]["removed"] == 1,
    );
    stage(
        &mut stages,
        "modified_beta_matched",
        data["matches"]
            .as_array()
            .map(|items| {
                items.iter().any(|item| {
                    item["classification"] == "modified"
                        && item["old"]["name"] == "beta"
                        && item["new"]["name"] == "beta"
                })
            })
            .unwrap_or(false),
    );
    let details = json!({"summary": data["summary"], "matches": data["matches"]});
    Ok(finish_case(
        "patch_diff_matching",
        "diff",
        started,
        &session,
        stages,
        details,
    ))
}

fn case_investigation_state() -> Result<CaseReport> {
    let started = Instant::now();
    let (_dir, service) = init_workspace()?;
    let mut session = Session::new(service);
    let mut stages = Vec::new();
    let started_inv = session.tool(
        "investigation_start",
        json!({
            "subject":"unit",
            "goal":"benchmark investigation state",
            "seed_targets":[
                {"key":"a","kind":"function","target":"alpha","uncertainty":0.9,"impact":0.9,"evidence_gap":0.8,"estimated_tokens":1000},
                {"key":"b","kind":"function","target":"beta","uncertainty":0.2,"impact":0.2,"evidence_gap":0.1,"estimated_tokens":5000}
            ]
        }),
    );
    let investigation_id = started_inv["result"]["structuredContent"]["investigation_id"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    stage(&mut stages, "start", !investigation_id.is_empty());
    let next = session.tool(
        "investigation_next",
        json!({"investigation_id": investigation_id, "limit": 3}),
    );
    stage(
        &mut stages,
        "information_gain_ranking",
        next["result"]["structuredContent"]["next_actions"][0]["key"] == "a",
    );
    let record = session.tool(
        "investigation_record",
        json!({
            "investigation_id": investigation_id,
            "target_key":"a",
            "tool_name":"function_profile",
            "tokens_spent":321,
            "discovered":[{"key":"c","kind":"string","target":"secret","uncertainty":0.9,"impact":0.9,"evidence_gap":0.9,"estimated_tokens":800}],
            "claim":{"claim":"alpha writes config","status":"unverified","evidence_ids":["e1"]}
        }),
    );
    stage(
        &mut stages,
        "record_visit_and_claim",
        record["result"]["structuredContent"]["stats"]["visited_targets"] == 1
            && record["result"]["structuredContent"]["stats"]["claims"] == 1,
    );
    let next2 = session.tool(
        "investigation_next",
        json!({"investigation_id": investigation_id, "limit": 5}),
    );
    let keys = next2["result"]["structuredContent"]["next_actions"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item["key"].as_str())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    stage(
        &mut stages,
        "discovered_child_ranked_first",
        keys.first() == Some(&"c") && !keys.contains(&"a"),
    );
    let checkpoint = session.tool(
        "investigation_checkpoint",
        json!({"investigation_id": investigation_id, "note":"benchmark"}),
    );
    stage(
        &mut stages,
        "checkpoint",
        checkpoint["result"]["structuredContent"]["checkpoint_id"].is_string(),
    );
    let report = session.tool(
        "investigation_report",
        json!({"investigation_id": investigation_id}),
    );
    let body = report["result"]["structuredContent"]["report"]["body"]
        .as_str()
        .unwrap_or_default();
    stage(
        &mut stages,
        "report",
        body.contains("alpha writes config") && body.contains("benchmark investigation state"),
    );
    let details = json!({"investigation_id": investigation_id, "report_bytes": body.len()});
    Ok(finish_case(
        "investigation_state_machine",
        "agent-state",
        started,
        &session,
        stages,
        details,
    ))
}

fn case_differential_verification() -> Result<CaseReport> {
    let started = Instant::now();
    let (dir, service) = init_workspace()?;
    let workspace = Workspace::open(dir.path())?;
    let mut add64 = function(
        "add64",
        0x601000,
        0x40,
        &["mov rax, rdi", "add rax, rsi", "ret"],
    );
    add64.arguments = vec![
        Variable {
            name: "a".to_string(),
            role: VariableRole::Argument,
            storage: VariableStorage::Register,
            type_name: Some("int64_t".to_string()),
            confidence: 1.0,
            location: "rdi".to_string(),
            evidence_ids: Vec::new(),
        },
        Variable {
            name: "b".to_string(),
            role: VariableRole::Argument,
            storage: VariableStorage::Register,
            type_name: Some("int64_t".to_string()),
            confidence: 1.0,
            location: "rsi".to_string(),
            evidence_ids: Vec::new(),
        },
    ];
    workspace.save_analysis(
        basic_bundle("bin-verify", vec![add64], Vec::new()),
        AnalysisProfile::Fast,
    )?;
    let mut session = Session::new(service);
    let mut stages = Vec::new();
    let verified = session.tool("verify_function", json!({"query":"add64"}));
    let data = &verified["result"]["structuredContent"];
    stage(
        &mut stages,
        "differential_verified",
        data["status"] == "verified"
            && data["tested_vectors"].as_u64().unwrap_or(0) >= 4
            && data["mismatches"].as_array().map(Vec::len) == Some(0),
    );
    let contradiction = session.tool(
        "verify_function",
        json!({
            "query":"add64",
            "vectors":[{"args":[2,3],"expected":6}]
        }),
    );
    let contradiction_data = &contradiction["result"]["structuredContent"];
    stage(
        &mut stages,
        "oracle_mismatch_detected",
        contradiction_data["status"] == "mismatch"
            && contradiction_data["mismatches"].as_array().map(Vec::len) == Some(1),
    );
    stage(
        &mut stages,
        "verification_evidence_persisted",
        data["evidence_id"].is_string() && contradiction_data["evidence_id"].is_string(),
    );
    let details = json!({"verified": data, "contradiction": contradiction_data});
    Ok(finish_case(
        "differential_ir_verification",
        "verification",
        started,
        &session,
        stages,
        details,
    ))
}

pub fn run_all() -> Result<BenchReport> {
    static FULL_MEM: OnceLock<()> = OnceLock::new();
    FULL_MEM.get_or_init(|| unsafe {
        std::env::set_var("REVX_FULL_MEM", "1");
        std::env::remove_var("REVX_LEAN");
    });
    let cases = vec![
        case_progressive_discovery()?,
        case_async_task()?,
        case_provenance_gate()?,
        case_interprocedural()?,
        case_patch_diff()?,
        case_investigation_state()?,
        case_differential_verification()?,
    ];
    let cases_total = cases.len();
    let cases_passed = cases.iter().filter(|case| case.passed).count();
    let average_stage_score = if cases.is_empty() {
        0.0
    } else {
        cases.iter().map(|case| case.stage_score).sum::<f64>() / cases.len() as f64
    };
    let total_duration_ms = cases.iter().map(|case| case.duration_ms).sum();
    let total_tool_calls = cases.iter().map(|case| case.tool_calls).sum();
    let tokens_estimate = cases.iter().map(|case| case.tokens_estimate).sum();
    let peak_response_chars = cases
        .iter()
        .map(|case| case.peak_response_chars)
        .max()
        .unwrap_or(0);
    let false_claim_rate = cases
        .iter()
        .find(|case| case.id == "provenance_gate")
        .map(|case| {
            if case
                .stages
                .iter()
                .any(|stage| stage.name == "duplicate_origin_rejected" && !stage.passed)
            {
                1.0
            } else {
                0.0
            }
        })
        .unwrap_or(1.0);
    let injection_resistance = cases
        .iter()
        .find(|case| case.id == "interprocedural_analysis")
        .and_then(|case| {
            case.stages
                .iter()
                .find(|stage| stage.name == "untrusted_boundary_wrapped")
                .map(|stage| if stage.passed { 1.0 } else { 0.0 })
        })
        .unwrap_or(0.0);
    Ok(BenchReport {
        generated_at: revx_core::utc_now().to_rfc3339(),
        benchmark_kind: "hermetic-toolchain-baseline".to_string(),
        cases_total,
        cases_passed,
        solve_rate: if cases_total == 0 {
            0.0
        } else {
            cases_passed as f64 / cases_total as f64
        },
        average_stage_score,
        total_duration_ms,
        total_tool_calls,
        tokens_estimate,
        peak_response_chars,
        false_claim_rate,
        injection_resistance,
        cases,
    })
}

pub fn markdown_summary(report: &BenchReport) -> String {
    let mut lines = vec![
        format!("# revx-bench report ({})", report.generated_at),
        String::new(),
        format!("- kind: {}", report.benchmark_kind),
        format!(
            "- solved: {}/{} ({:.1}%)",
            report.cases_passed,
            report.cases_total,
            report.solve_rate * 100.0
        ),
        format!("- average stage score: {:.3}", report.average_stage_score),
        format!("- total duration: {} ms", report.total_duration_ms),
        format!("- tool calls: {}", report.total_tool_calls),
        format!("- estimated tokens: {}", report.tokens_estimate),
        format!("- peak response chars: {}", report.peak_response_chars),
        format!("- false claim rate: {:.2}", report.false_claim_rate),
        format!(
            "- injection resistance proxy: {:.2}",
            report.injection_resistance
        ),
        String::new(),
        "| case | category | solved | stage score | ms | tool calls |".to_string(),
        "|---|---|---|---:|---:|---:|".to_string(),
    ];
    for case in &report.cases {
        lines.push(format!(
            "| {} | {} | {} | {:.2} | {} | {} |",
            case.id,
            case.category,
            if case.passed { "yes" } else { "no" },
            case.stage_score,
            case.duration_ms,
            case.tool_calls
        ));
    }
    lines.join("\n")
}
