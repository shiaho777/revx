use anyhow::{Context, Result, bail};
use revx_core::{AnalysisProfile, AnalysisRunRequest, CapabilityRequest, CapabilityResponse};
use revx_daemon::CapabilityService;
use revx_verify::{VerificationMismatch, verify_function};
use revx_workspace::Workspace;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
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
    pub unsupported_reasons: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MismatchDetail {
    pub function: String,
    pub address: u64,
    pub blocks: Vec<Vec<String>>,
    pub mismatches: Vec<VerificationMismatch>,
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
    pub verified: usize,
    pub mismatch: usize,
    pub unsupported: usize,
    pub verified_rate: f64,
    pub mismatch_rate: f64,
    pub unsupported_rate: f64,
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

fn analyze_binary(
    binary_path: &Path,
    source_name: &str,
    optimization: &str,
    architecture: &str,
    config: &CorpusConfig,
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
    let arch_enum = summary.architecture;
    let limit = config.max_functions.unwrap_or(usize::MAX);
    let mut verified = 0usize;
    let mut mismatch = 0usize;
    let mut unsupported = 0usize;
    let mut verified_functions = Vec::new();
    let mut mismatch_functions = Vec::new();
    let mut mismatch_details = Vec::new();
    let mut unsupported_reasons: BTreeMap<String, usize> = BTreeMap::new();
    let mut verify_ms = 0u128;
    let mut analyzed_functions = 0usize;
    for function in functions.iter().take(limit) {
        analyzed_functions += 1;
        let started = Instant::now();
        let result = verify_function(arch_enum, function, &references, &[], config.max_steps);
        verify_ms += started.elapsed().as_millis();
        match result.status.as_str() {
            "verified" => {
                verified += 1;
                if verified_functions.len() < 12 {
                    verified_functions.push(format!("{}@{:#x}", function.name, function.address));
                }
            }
            "mismatch" => {
                mismatch += 1;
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
        verified,
        mismatch,
        unsupported,
        verified_rate: verified as f64 / denominator,
        mismatch_rate: mismatch as f64 / denominator,
        unsupported_rate: unsupported as f64 / denominator,
        verified_functions,
        mismatch_functions,
        mismatch_details,
        unsupported_reasons,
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
        verified: 0,
        mismatch: 0,
        unsupported: 0,
        verified_rate: 0.0,
        mismatch_rate: 0.0,
        unsupported_rate: 0.0,
        verified_functions: Vec::new(),
        mismatch_functions: Vec::new(),
        mismatch_details: Vec::new(),
        unsupported_reasons: BTreeMap::new(),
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
        for optimization in &config.optimizations {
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
    let verified: usize = cases.iter().map(|case| case.verified).sum();
    let mismatch: usize = cases.iter().map(|case| case.mismatch).sum();
    let unsupported: usize = cases.iter().map(|case| case.unsupported).sum();
    let denominator = analyzed_functions.max(1) as f64;
    CorpusSummary {
        cases_total,
        cases_compiled,
        cases_analyzed,
        total_analysis_ms,
        total_verify_ms,
        total_functions,
        analyzed_functions,
        verified,
        mismatch,
        unsupported,
        verified_rate: verified as f64 / denominator,
        mismatch_rate: mismatch as f64 / denominator,
        unsupported_rate: unsupported as f64 / denominator,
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
    lines.push(String::new());
    lines.push(
        "| case | compiled | functions | analyzed | verified | mismatch | unsupported | analysis ms | verify ms |"
            .to_string(),
    );
    lines.push("|---|---:|---:|---:|---:|---:|---:|---:|---:|".to_string());
    for case in &report.cases {
        lines.push(format!(
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} |",
            case.id,
            case.compiled,
            case.function_count,
            case.analyzed_functions,
            case.verified,
            case.mismatch,
            case.unsupported,
            case.analysis_ms,
            case.verify_ms
        ));
    }
    lines.join("\n")
}
