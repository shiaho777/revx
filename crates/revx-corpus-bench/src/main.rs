use anyhow::{Context, Result, bail};
use revx_core::AnalysisProfile;
use revx_corpus_bench::{CorpusConfig, markdown_summary, run_corpus};
use std::path::PathBuf;

fn main() {
    if let Err(error) = run() {
        eprintln!("revx-corpus-bench error: {error:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let mut config = CorpusConfig::default();
    let mut out: Option<PathBuf> = None;
    let mut source_seen = false;
    let mut opt_seen = false;
    let mut arch_seen = false;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--out" => {
                out = Some(PathBuf::from(
                    args.next().context("--out requires a file path")?,
                ));
            }
            "--cc" => {
                config.compiler = Some(args.next().context("--cc requires a compiler path")?);
            }
            "--source" => {
                if !source_seen {
                    config.sources.clear();
                    source_seen = true;
                }
                config
                    .sources
                    .push(args.next().context("--source requires a name")?);
            }
            "--opt" => {
                if !opt_seen {
                    config.optimizations.clear();
                    opt_seen = true;
                }
                config
                    .optimizations
                    .push(args.next().context("--opt requires a level")?);
            }
            "--arch" => {
                if !arch_seen {
                    config.architectures.clear();
                    arch_seen = true;
                }
                config
                    .architectures
                    .push(args.next().context("--arch requires a name")?);
            }
            "--max-functions" => {
                config.max_functions = Some(
                    args.next()
                        .context("--max-functions requires a number")?
                        .parse()
                        .context("invalid --max-functions")?,
                );
            }
            "--max-steps" => {
                config.max_steps = args
                    .next()
                    .context("--max-steps requires a number")?
                    .parse()
                    .context("invalid --max-steps")?;
            }
            "--profile" => {
                let profile = args.next().context("--profile requires fast|full")?;
                config.profile = match profile.as_str() {
                    "fast" => AnalysisProfile::Fast,
                    "full" => AnalysisProfile::Full,
                    other => bail!("unknown profile: {other}"),
                };
            }
            "--help" | "-h" => {
                println!(
                    "usage: revx-corpus-bench [--out report.json] [--cc PATH] [--source NAME]... [--opt 0|2]... [--arch arm64|x86_64]... [--profile fast|full] [--max-functions N] [--max-steps N]"
                );
                return Ok(());
            }
            other => bail!("unknown argument: {other}"),
        }
    }
    let report = run_corpus(&config)?;
    println!("{}", markdown_summary(&report));
    let json = serde_json::to_string_pretty(&report)?;
    let path = out.unwrap_or_else(|| PathBuf::from("revx-corpus-bench-report.json"));
    std::fs::write(&path, &json).with_context(|| format!("write {}", path.display()))?;
    eprintln!("wrote {}", path.display());
    Ok(())
}
