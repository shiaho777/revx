pub mod native_oracle;

use anyhow::{Context, Result, bail};
use revx_core::{AnalysisProfile, AnalysisRunRequest, CapabilityRequest, CapabilityResponse};
use revx_daemon::CapabilityService;
use revx_verify::{TestVector, VerificationMismatch, verify_function};
use revx_workspace::Workspace;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::process::Command;
use std::sync::OnceLock;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tempfile::tempdir;

pub const CORPUS_SOURCES: &[(&str, &str)] = &[
    ("arithmetic", include_str!("../../../corpus/c/arithmetic.c")),
    ("control", include_str!("../../../corpus/c/control.c")),
    ("memory", include_str!("../../../corpus/c/memory.c")),
    ("strings", include_str!("../../../corpus/c/strings.c")),
    ("mixed", include_str!("../../../corpus/c/mixed.c")),
];

#[derive(Debug, Clone)]
pub struct CorpusConfig {
    pub sources: Vec<String>,
    pub optimizations: Vec<String>,
    pub architectures: Vec<String>,
    pub compiler: Option<String>,
    pub max_functions: Option<usize>,
    pub profile: AnalysisProfile,
    pub max_steps: usize,
}

impl Default for CorpusConfig {
    fn default() -> Self {
        let architectures = if std::env::consts::OS == "macos" {
            vec!["arm64".to_string(), "x86_64".to_string()]
        } else if std::env::consts::ARCH == "aarch64" || std::env::consts::ARCH == "arm64" {
            vec!["arm64".to_string()]
        } else {
            vec!["x86_64".to_string()]
        };
        Self {
            sources: CORPUS_SOURCES
                .iter()
                .map(|(name, _)| (*name).to_string())
                .collect(),
            optimizations: vec!["0".to_string(), "2".to_string()],
            architectures,
            compiler: None,
            max_functions: None,
            profile: AnalysisProfile::Full,
            max_steps: 5_000,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorpusCaseReport {
    pub id: String,
    pub source: String,
    pub optimization: String,
    pub architecture: String,
    pub compiled: bool,
    pub compile_error: Option<String>,
    pub analysis_error: Option<String>,
    pub analysis_ms: u128,
    pub verify_ms: u128,
    pub function_count: usize,
    pub analyzed_functions: usize,
    #[serde(default)]
    pub padding_functions: usize,
    pub verified: usize,
    pub mismatch: usize,
    pub unsupported: usize,
    pub verified_rate: f64,
    pub mismatch_rate: f64,
    pub unsupported_rate: f64,
    pub verified_functions: Vec<String>,
    pub mismatch_functions: Vec<String>,
    #[serde(default)]
    pub mismatch_details: Vec<MismatchDetail>,
    #[serde(default)]
    pub unsupported_details: Vec<UnsupportedDetail>,
    pub unsupported_reasons: BTreeMap<String, usize>,
    #[serde(default)]
    pub external: Option<ExternalReport>,
    #[serde(default)]
    pub native_oracle_vectors: usize,
    #[serde(default)]
    pub oracle_verified: usize,
    #[serde(default)]
    pub oracle_mismatch: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MismatchDetail {
    pub function: String,
    pub address: u64,
    pub blocks: Vec<Vec<String>>,
    pub mismatches: Vec<VerificationMismatch>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnsupportedDetail {
    pub function: String,
    pub address: u64,
    pub blocks: Vec<Vec<String>>,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ExternalReport {
    pub tool: String,
    pub available: bool,
    pub external_functions: usize,
    pub revx_functions: usize,
    pub matched_functions: usize,
    pub missing_external_functions: Vec<String>,
    pub extra_revx_functions: Vec<String>,
    pub external_instructions: usize,
    pub revx_instructions: usize,
    pub overlapping_instructions: usize,
    pub mnemonic_matches: usize,
    pub mnemonic_match_rate: f64,
    pub missing_revx_instructions: usize,
    pub extra_revx_instructions: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CorpusSummary {
    pub cases_total: usize,
    pub cases_compiled: usize,
    pub cases_analyzed: usize,
    pub total_analysis_ms: u128,
    pub total_verify_ms: u128,
    pub total_functions: usize,
    pub analyzed_functions: usize,
    #[serde(default)]
    pub padding_functions: usize,
    pub verified: usize,
    pub mismatch: usize,
    pub unsupported: usize,
    pub verified_rate: f64,
    pub mismatch_rate: f64,
    pub unsupported_rate: f64,
    pub external_cases: usize,
    pub external_functions: usize,
    pub external_matched_functions: usize,
    pub external_overlapping_instructions: usize,
    pub external_mnemonic_matches: usize,
    pub external_missing_revx_instructions: usize,
    pub external_extra_revx_instructions: usize,
    pub external_mnemonic_match_rate: f64,
    pub native_oracle_vectors: usize,
    pub oracle_verified: usize,
    pub oracle_mismatch: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorpusReport {
    pub generated_at: String,
    pub corpus_kind: String,
    pub profile: String,
    pub compiler: String,
    pub summary: CorpusSummary,
    pub cases: Vec<CorpusCaseReport>,
}

fn enable_full_memory() {
    static FULL_MEM: OnceLock<()> = OnceLock::new();
    FULL_MEM.get_or_init(|| unsafe {
        std::env::set_var("REVX_FULL_MEM", "1");
        std::env::remove_var("REVX_LEAN");
    });
}

fn find_compiler(configured: Option<&str>) -> String {
    if let Some(compiler) = configured
        && !compiler.trim().is_empty()
    {
        return compiler.to_string();
    }
    if Path::new("/usr/bin/clang").exists() {
        return "/usr/bin/clang".to_string();
    }
    if Path::new("/usr/bin/cc").exists() {
        return "/usr/bin/cc".to_string();
    }
    "clang".to_string()
}

fn target_triple(architecture: &str) -> Option<&'static str> {
    match (std::env::consts::OS, architecture) {
        ("macos", "arm64") => Some("arm64-apple-macos11"),
        ("macos", "x86_64") => Some("x86_64-apple-macos11"),
        ("linux", "arm64") => Some("aarch64-linux-gnu"),
        ("linux", "x86_64") => Some("x86_64-linux-gnu"),
        _ => None,
    }
}

fn source_text(name: &str) -> Option<&'static str> {
    CORPUS_SOURCES
        .iter()
        .find(|(source, _)| *source == name)
        .map(|(_, text)| *text)
}

fn compile_case(
    compiler: &str,
    source_path: &Path,
    output_path: &Path,
    optimization: &str,
    architecture: &str,
) -> std::result::Result<(), String> {
    let Some(triple) = target_triple(architecture) else {
        return Err(format!(
            "target {architecture} is not supported on {}",
            std::env::consts::OS
        ));
    };
    let output = Command::new(compiler)
        .arg(format!("-O{}", optimization.trim_start_matches('O')))
        .arg("-std=c11")
        .arg("-Wno-unused-parameter")
        .arg("-target")
        .arg(triple)
        .arg(source_path)
        .arg("-o")
        .arg(output_path)
        .output()
        .map_err(|error| format!("spawn {compiler}: {error}"))?;
    if output.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(stderr.lines().take(3).collect::<Vec<_>>().join(" | "))
    }
}

fn parse_nm_functions(output: &str) -> BTreeMap<String, u64> {
    let mut functions = BTreeMap::new();
    for line in output.lines() {
        let mut parts = line.split_whitespace();
        let Some(address) = parts.next() else {
            continue;
        };
        let Some(kind) = parts.next() else {
            continue;
        };
        let Some(name) = parts.next() else {
            continue;
        };
        if !matches!(kind, "T" | "t") || name.contains("__mh_execute_header") {
            continue;
        }
        if let Ok(address) = u64::from_str_radix(address, 16) {
            functions.insert(name.to_string(), address);
        }
    }
    functions
}

fn normalize_mnemonic(mnemonic: &str) -> String {
    let lower = mnemonic.to_ascii_lowercase();
    let known = [
        "mov", "add", "sub", "cmp", "test", "lea", "xor", "and", "or", "imul", "shl", "shr", "sar",
        "push", "pop", "ret", "call", "jmp", "nop", "leave", "xchg",
    ];
    if let Some(stripped) = lower
        .strip_suffix('q')
        .or_else(|| lower.strip_suffix('l'))
        .or_else(|| lower.strip_suffix('w'))
        .or_else(|| lower.strip_suffix('b'))
        && known.contains(&stripped)
    {
        return stripped.to_string();
    }
    lower
}

fn parse_otool_functions(output: &str) -> HashMap<String, Vec<(u64, String)>> {
    let mut functions: HashMap<String, Vec<(u64, String)>> = HashMap::new();
    let mut current: Option<String> = None;
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('/') || trimmed.starts_with('(') {
            continue;
        }
        if trimmed.ends_with(':') && !trimmed.contains(' ') {
            let name = trimmed.trim_end_matches(':').to_string();
            functions.entry(name.clone()).or_default();
            current = Some(name);
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(address) = parts.next() else {
            continue;
        };
        let Some(mnemonic) = parts.next() else {
            continue;
        };
        if !address
            .chars()
            .all(|character| character.is_ascii_hexdigit())
        {
            continue;
        }
        let Ok(address) = u64::from_str_radix(address, 16) else {
            continue;
        };
        if let Some(name) = &current {
            functions
                .entry(name.clone())
                .or_default()
                .push((address, normalize_mnemonic(mnemonic)));
        }
    }
    functions
}

fn external_compare(binary_path: &Path, functions: &[revx_core::Function]) -> ExternalReport {
    let mut report = ExternalReport {
        tool: "nm+otool".to_string(),
        ..ExternalReport::default()
    };
    if !Path::new("/usr/bin/nm").exists() || !Path::new("/usr/bin/otool").exists() {
        return report;
    }
    let Ok(nm_output) = Command::new("/usr/bin/nm").arg(binary_path).output() else {
        return report;
    };
    let Ok(otool_output) = Command::new("/usr/bin/otool")
        .arg("-tv")
        .arg(binary_path)
        .output()
    else {
        return report;
    };
    if !nm_output.status.success() || !otool_output.status.success() {
        return report;
    }
    report.available = true;
    let external_functions = parse_nm_functions(&String::from_utf8_lossy(&nm_output.stdout));
    let external_instructions =
        parse_otool_functions(&String::from_utf8_lossy(&otool_output.stdout));
    let mut revx_instructions: HashMap<String, Vec<(u64, String)>> = HashMap::new();
    for function in functions {
        let mut instructions = Vec::new();
        for block in &function.blocks {
            for instruction in &block.instructions {
                let mnemonic = instruction
                    .text
                    .split_whitespace()
                    .next()
                    .unwrap_or_default();
                instructions.push((instruction.address, normalize_mnemonic(mnemonic)));
            }
        }
        revx_instructions.insert(function.name.clone(), instructions);
    }
    report.external_functions = external_functions.len();
    report.revx_functions = functions.len();
    let revx_names = functions
        .iter()
        .map(|function| function.name.clone())
        .collect::<BTreeSet<_>>();
    for name in external_functions.keys() {
        if revx_names.contains(name) {
            report.matched_functions += 1;
        } else if report.missing_external_functions.len() < 20 {
            report.missing_external_functions.push(name.clone());
        }
    }
    for name in &revx_names {
        if !external_functions.contains_key(name) && report.extra_revx_functions.len() < 20 {
            report.extra_revx_functions.push(name.clone());
        }
    }
    for name in external_functions.keys() {
        let Some(revx) = revx_instructions.get(name) else {
            continue;
        };
        let Some(external) = external_instructions.get(name) else {
            continue;
        };
        let external_set = external
            .iter()
            .map(|(address, _)| *address)
            .collect::<BTreeSet<_>>();
        let revx_set = revx
            .iter()
            .map(|(address, _)| *address)
            .collect::<BTreeSet<_>>();
        let external_mnemonic = external
            .iter()
            .map(|(address, mnemonic)| (*address, mnemonic.as_str()))
            .collect::<HashMap<_, _>>();
        report.external_instructions += external.len();
        report.revx_instructions += revx.len();
        for (address, mnemonic) in revx {
            if external_set.contains(address) {
                report.overlapping_instructions += 1;
                if external_mnemonic.get(address).copied() == Some(mnemonic.as_str()) {
                    report.mnemonic_matches += 1;
                }
            }
        }
        report.missing_revx_instructions += external_set.difference(&revx_set).count();
        report.extra_revx_instructions += revx_set.difference(&external_set).count();
    }
    report.mnemonic_match_rate = if report.overlapping_instructions == 0 {
        0.0
    } else {
        report.mnemonic_matches as f64 / report.overlapping_instructions as f64
    };
    report
}

fn analyze_binary(
    binary_path: &Path,
    source_name: &str,
    optimization: &str,
    architecture: &str,
    config: &CorpusConfig,
    oracle_vectors: &HashMap<String, Vec<TestVector>>,
) -> Result<CorpusCaseReport> {
    let workspace_dir = tempdir().context("create corpus workspace")?;
    Workspace::init(workspace_dir.path(), "revx-corpus-bench", None)
        .context("init corpus workspace")?;
    let service = CapabilityService::new(workspace_dir.path().to_path_buf());
    let analysis_started = Instant::now();
    let response = service
        .dispatch(CapabilityRequest::AnalysisRun(AnalysisRunRequest {
            binary_path: binary_path.display().to_string(),
            profile: config.profile,
        }))
        .context("analysis_run failed")?;
    let analysis_ms = analysis_started.elapsed().as_millis();
    let summary = match response {
        CapabilityResponse::AnalysisRun(response) => response.summary,
        _ => bail!("unexpected response for analysis_run"),
    };
    let workspace = Workspace::open(workspace_dir.path()).context("open corpus workspace")?;
    let functions = workspace.list_functions().context("list functions")?;
    let references = workspace.list_references().context("list references")?;
    let external = external_compare(binary_path, &functions);
    let arch_enum = summary.architecture;
    let limit = config.max_functions.unwrap_or(usize::MAX);
    let mut verified = 0usize;
    let mut mismatch = 0usize;
    let mut unsupported = 0usize;
    let mut verified_functions = Vec::new();
    let mut mismatch_functions = Vec::new();
    let mut mismatch_details = Vec::new();
    let mut unsupported_details = Vec::new();
    let mut unsupported_reasons: BTreeMap<String, usize> = BTreeMap::new();
    let mut verify_ms = 0u128;
    let mut analyzed_functions = 0usize;
    let mut padding_functions = 0usize;
    let mut native_oracle_vectors = 0usize;
    let mut oracle_verified = 0usize;
    let mut oracle_mismatch = 0usize;
    for function in functions.iter().take(limit) {
        if function.blocks.iter().all(|block| {
            block.instructions.iter().all(|instruction| {
                let text = instruction.text.trim();
                text.starts_with("nop") || text == "xchg ax,ax" || text == "endbr64"
            })
        }) {
            padding_functions += 1;
            continue;
        }
        analyzed_functions += 1;
        let started = Instant::now();
        let expected_vectors = oracle_vectors
            .get(&function.name)
            .cloned()
            .unwrap_or_default();
        let uses_oracle = !expected_vectors.is_empty();
        let vectors = if uses_oracle {
            expected_vectors.clone()
        } else {
            Vec::new()
        };
        let result = verify_function(arch_enum, function, &references, &vectors, config.max_steps);
        verify_ms += started.elapsed().as_millis();
        match result.status.as_str() {
            "verified" => {
                verified += 1;
                if uses_oracle {
                    native_oracle_vectors += expected_vectors.len();
                    oracle_verified += 1;
                }
                if verified_functions.len() < 12 {
                    verified_functions.push(format!("{}@{:#x}", function.name, function.address));
                }
            }
            "mismatch" => {
                mismatch += 1;
                if uses_oracle {
                    native_oracle_vectors += expected_vectors.len();
                    oracle_mismatch += 1;
                }
                if mismatch_functions.len() < 12 {
                    let reason = result
                        .mismatches
                        .first()
                        .map(|item| item.reason.clone())
                        .unwrap_or_else(|| "mismatch".to_string());
                    mismatch_functions.push(format!(
                        "{}@{:#x}: {reason}",
                        function.name, function.address
                    ));
                }
                if mismatch_details.len() < 12 {
                    mismatch_details.push(MismatchDetail {
                        function: function.name.clone(),
                        address: function.address,
                        blocks: function
                            .blocks
                            .iter()
                            .map(|block| {
                                block
                                    .instructions
                                    .iter()
                                    .map(|instruction| instruction.text.to_string())
                                    .collect()
                            })
                            .collect(),
                        mismatches: result.mismatches.clone(),
                    });
                }
            }
            _ => {
                unsupported += 1;
                let reason = result
                    .unsupported_reasons
                    .first()
                    .cloned()
                    .unwrap_or_else(|| "unspecified".to_string());
                *unsupported_reasons.entry(reason).or_insert(0) += 1;
                if unsupported_details.len() < 16 {
                    unsupported_details.push(UnsupportedDetail {
                        function: function.name.clone(),
                        address: function.address,
                        blocks: function
                            .blocks
                            .iter()
                            .map(|block| {
                                block
                                    .instructions
                                    .iter()
                                    .map(|instruction| instruction.text.to_string())
                                    .collect()
                            })
                            .collect(),
                        reason: result
                            .unsupported_reasons
                            .first()
                            .cloned()
                            .unwrap_or_else(|| "unspecified".to_string()),
                    });
                }
            }
        }
    }
    let denominator = analyzed_functions.max(1) as f64;
    Ok(CorpusCaseReport {
        id: format!("{source_name}_O{optimization}_{architecture}"),
        source: source_name.to_string(),
        optimization: optimization.to_string(),
        architecture: architecture.to_string(),
        compiled: true,
        compile_error: None,
        analysis_error: None,
        analysis_ms,
        verify_ms,
        function_count: summary.function_count,
        analyzed_functions,
        padding_functions,
        verified,
        mismatch,
        unsupported,
        verified_rate: verified as f64 / denominator,
        mismatch_rate: mismatch as f64 / denominator,
        unsupported_rate: unsupported as f64 / denominator,
        verified_functions,
        mismatch_functions,
        mismatch_details,
        unsupported_details,
        unsupported_reasons,
        external: Some(external),
        native_oracle_vectors,
        oracle_verified,
        oracle_mismatch,
    })
}

fn failed_case(
    source_name: &str,
    optimization: &str,
    architecture: &str,
    compiled: bool,
    compile_error: Option<String>,
    analysis_error: Option<String>,
) -> CorpusCaseReport {
    CorpusCaseReport {
        id: format!("{source_name}_O{optimization}_{architecture}"),
        source: source_name.to_string(),
        optimization: optimization.to_string(),
        architecture: architecture.to_string(),
        compiled,
        compile_error: compile_error.clone(),
        analysis_error: analysis_error.clone(),
        analysis_ms: 0,
        verify_ms: 0,
        function_count: 0,
        analyzed_functions: 0,
        padding_functions: 0,
        verified: 0,
        mismatch: 0,
        unsupported: 0,
        verified_rate: 0.0,
        mismatch_rate: 0.0,
        unsupported_rate: 0.0,
        verified_functions: Vec::new(),
        mismatch_functions: Vec::new(),
        mismatch_details: Vec::new(),
        unsupported_details: Vec::new(),
        unsupported_reasons: BTreeMap::new(),
        external: None,
        native_oracle_vectors: 0,
        oracle_verified: 0,
        oracle_mismatch: 0,
    }
}

pub fn run_corpus(config: &CorpusConfig) -> Result<CorpusReport> {
    enable_full_memory();
    let compiler = find_compiler(config.compiler.as_deref());
    let build_dir = tempdir().context("create corpus build dir")?;
    let mut cases = Vec::new();
    for source_name in &config.sources {
        let Some(source) = source_text(source_name) else {
            cases.push(failed_case(
                source_name,
                "-",
                "-",
                false,
                Some(format!("unknown corpus source: {source_name}")),
                None,
            ));
            continue;
        };
        let source_path = build_dir.path().join(format!("{source_name}.c"));
        std::fs::write(&source_path, source).with_context(|| format!("write {source_name}.c"))?;
        let host_arch = native_oracle::host_arch();
        for optimization in &config.optimizations {
            let oracle_vectors = if host_arch == "unknown"
                || !config
                    .architectures
                    .iter()
                    .any(|architecture| architecture == host_arch)
            {
                HashMap::new()
            } else {
                native_oracle::build_oracle_vectors(
                    &compiler,
                    source_name,
                    &source_path,
                    optimization,
                    build_dir.path(),
                )
            };
            for architecture in &config.architectures {
                let binary_path = build_dir
                    .path()
                    .join(format!("{source_name}_O{optimization}_{architecture}"));
                match compile_case(
                    &compiler,
                    &source_path,
                    &binary_path,
                    optimization,
                    architecture,
                ) {
                    Ok(()) => match analyze_binary(
                        &binary_path,
                        source_name,
                        optimization,
                        architecture,
                        config,
                        &oracle_vectors,
                    ) {
                        Ok(report) => cases.push(report),
                        Err(error) => cases.push(failed_case(
                            source_name,
                            optimization,
                            architecture,
                            true,
                            None,
                            Some(format!("{error:#}")),
                        )),
                    },
                    Err(error) => cases.push(failed_case(
                        source_name,
                        optimization,
                        architecture,
                        false,
                        Some(error),
                        None,
                    )),
                }
            }
        }
    }
    let summary = summarize(&cases);
    let profile = match config.profile {
        AnalysisProfile::Fast => "fast",
        AnalysisProfile::Full => "full",
    };
    Ok(CorpusReport {
        generated_at: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs().to_string())
            .unwrap_or_default(),
        corpus_kind: "real-compiler-c".to_string(),
        profile: profile.to_string(),
        compiler,
        summary,
        cases,
    })
}

fn summarize(cases: &[CorpusCaseReport]) -> CorpusSummary {
    let cases_total = cases.len();
    let cases_compiled = cases.iter().filter(|case| case.compiled).count();
    let cases_analyzed = cases
        .iter()
        .filter(|case| case.analysis_error.is_none() && case.compiled)
        .count();
    let total_analysis_ms = cases.iter().map(|case| case.analysis_ms).sum();
    let total_verify_ms = cases.iter().map(|case| case.verify_ms).sum();
    let total_functions = cases.iter().map(|case| case.function_count).sum();
    let analyzed_functions: usize = cases.iter().map(|case| case.analyzed_functions).sum();
    let padding_functions: usize = cases.iter().map(|case| case.padding_functions).sum();
    let verified: usize = cases.iter().map(|case| case.verified).sum();
    let mismatch: usize = cases.iter().map(|case| case.mismatch).sum();
    let unsupported: usize = cases.iter().map(|case| case.unsupported).sum();
    let external_reports = cases
        .iter()
        .filter_map(|case| case.external.as_ref())
        .filter(|external| external.available)
        .collect::<Vec<_>>();
    let external_cases = external_reports.len();
    let external_functions = external_reports
        .iter()
        .map(|external| external.external_functions)
        .sum();
    let external_matched_functions = external_reports
        .iter()
        .map(|external| external.matched_functions)
        .sum();
    let external_overlapping_instructions = external_reports
        .iter()
        .map(|external| external.overlapping_instructions)
        .sum();
    let external_mnemonic_matches = external_reports
        .iter()
        .map(|external| external.mnemonic_matches)
        .sum();
    let external_missing_revx_instructions = external_reports
        .iter()
        .map(|external| external.missing_revx_instructions)
        .sum();
    let external_extra_revx_instructions = external_reports
        .iter()
        .map(|external| external.extra_revx_instructions)
        .sum();
    let external_mnemonic_match_rate = if external_overlapping_instructions == 0 {
        0.0
    } else {
        external_mnemonic_matches as f64 / external_overlapping_instructions as f64
    };
    let native_oracle_vectors: usize = cases.iter().map(|case| case.native_oracle_vectors).sum();
    let oracle_verified: usize = cases.iter().map(|case| case.oracle_verified).sum();
    let oracle_mismatch: usize = cases.iter().map(|case| case.oracle_mismatch).sum();
    let denominator = analyzed_functions.max(1) as f64;
    CorpusSummary {
        cases_total,
        cases_compiled,
        cases_analyzed,
        total_analysis_ms,
        total_verify_ms,
        total_functions,
        analyzed_functions,
        padding_functions,
        verified,
        mismatch,
        unsupported,
        verified_rate: verified as f64 / denominator,
        mismatch_rate: mismatch as f64 / denominator,
        unsupported_rate: unsupported as f64 / denominator,
        external_cases,
        external_functions,
        external_matched_functions,
        external_overlapping_instructions,
        external_mnemonic_matches,
        external_missing_revx_instructions,
        external_extra_revx_instructions,
        external_mnemonic_match_rate,
        native_oracle_vectors,
        oracle_verified,
        oracle_mismatch,
    }
}

pub fn markdown_summary(report: &CorpusReport) -> String {
    let mut lines = Vec::new();
    lines.push("# revx-corpus-bench report".to_string());
    lines.push(String::new());
    lines.push(format!("- corpus: {}", report.corpus_kind));
    lines.push(format!("- profile: {}", report.profile));
    lines.push(format!("- compiler: {}", report.compiler));
    lines.push(format!(
        "- cases: {}/{} compiled, {}/{} analyzed",
        report.summary.cases_compiled,
        report.summary.cases_total,
        report.summary.cases_analyzed,
        report.summary.cases_total
    ));
    lines.push(format!(
        "- functions: {} total, {} analyzed",
        report.summary.total_functions, report.summary.analyzed_functions
    ));
    lines.push(format!(
        "- padding/skipped functions: {}",
        report.summary.padding_functions
    ));
    lines.push(format!(
        "- verified: {} ({:.2}%)",
        report.summary.verified,
        report.summary.verified_rate * 100.0
    ));
    lines.push(format!(
        "- mismatch: {} ({:.2}%)",
        report.summary.mismatch,
        report.summary.mismatch_rate * 100.0
    ));
    lines.push(format!(
        "- unsupported: {} ({:.2}%)",
        report.summary.unsupported,
        report.summary.unsupported_rate * 100.0
    ));
    lines.push(format!(
        "- analysis time: {} ms; verify time: {} ms",
        report.summary.total_analysis_ms, report.summary.total_verify_ms
    ));
    lines.push(format!(
        "- external nm/otool: {} cases, functions matched {}/{}, instruction overlap {}, mnemonic match {:.2}%, missing revx instructions {}, extra revx instructions {}",
        report.summary.external_cases,
        report.summary.external_matched_functions,
        report.summary.external_functions,
        report.summary.external_overlapping_instructions,
        report.summary.external_mnemonic_match_rate * 100.0,
        report.summary.external_missing_revx_instructions,
        report.summary.external_extra_revx_instructions
    ));
    lines.push(format!(
        "- native C oracle: vectors {}, oracle-backed verified {}, oracle-backed mismatch {}",
        report.summary.native_oracle_vectors,
        report.summary.oracle_verified,
        report.summary.oracle_mismatch
    ));
    lines.push(String::new());
    lines.push(
        "| case | compiled | functions | analyzed | verified | mismatch | unsupported | ext funcs | matched | overlap | mnemonic% | analysis ms | verify ms |"
            .to_string(),
    );
    lines.push("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|".to_string());
    for case in &report.cases {
        let external = case.external.as_ref();
        lines.push(format!(
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {:.2} | {} | {} |",
            case.id,
            case.compiled,
            case.function_count,
            case.analyzed_functions,
            case.verified,
            case.mismatch,
            case.unsupported,
            external.map(|item| item.external_functions).unwrap_or(0),
            external.map(|item| item.matched_functions).unwrap_or(0),
            external
                .map(|item| item.overlapping_instructions)
                .unwrap_or(0),
            external
                .map(|item| item.mnemonic_match_rate * 100.0)
                .unwrap_or(0.0),
            case.analysis_ms,
            case.verify_ms
        ));
    }
    lines.join("\n")
}
