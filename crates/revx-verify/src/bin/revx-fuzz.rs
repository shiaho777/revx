use anyhow::{Context, Result};
use revx_verify::fuzz::{FuzzConfig, run_campaign};
use std::path::PathBuf;

fn main() {
    if let Err(error) = run() {
        eprintln!("revx-fuzz error: {error:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let mut config = FuzzConfig::default();
    let mut out: Option<PathBuf> = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--iterations" => {
                config.iterations_per_arch = args
                    .next()
                    .context("--iterations requires a number")?
                    .parse()
                    .context("invalid --iterations")?;
            }
            "--seed" => {
                config.seed = args
                    .next()
                    .context("--seed requires a number")?
                    .parse()
                    .context("invalid --seed")?;
            }
            "--max-failures" => {
                config.max_failures = args
                    .next()
                    .context("--max-failures requires a number")?
                    .parse()
                    .context("invalid --max-failures")?;
            }
            "--max-steps" => {
                config.max_steps = args
                    .next()
                    .context("--max-steps requires a number")?
                    .parse()
                    .context("invalid --max-steps")?;
            }
            "--out" => {
                out = Some(PathBuf::from(
                    args.next().context("--out requires a file path")?,
                ));
            }
            "--help" | "-h" => {
                println!(
                    "usage: revx-fuzz [--iterations N] [--seed N] [--max-failures N] [--max-steps N] [--out report.json]"
                );
                return Ok(());
            }
            other => anyhow::bail!("unknown argument: {other}"),
        }
    }
    let report = run_campaign(&config);
    println!(
        "revx-fuzz seed={} iterations_per_arch={} generated={} verified={} mismatches={} unsupported={}",
        report.seed,
        report.iterations_per_arch,
        report.generated,
        report.verified,
        report.mismatches,
        report.unsupported
    );
    for (arch, stats) in &report.stats {
        println!(
            "  {arch}: generated={} verified={} mismatches={} unsupported={}",
            stats.generated, stats.verified, stats.mismatches, stats.unsupported
        );
    }
    if let Some(failure) = report.failures.first() {
        println!(
            "first mismatch [{} iter {}]: {} :: {:?}",
            failure.architecture, failure.iteration, failure.reason, failure.instructions
        );
        if let Some(args) = &failure.minimized_args {
            println!("minimized args: {args:?}");
        }
    }
    if let Some(failure) = report.unsupported_examples.first() {
        println!(
            "first unsupported [{} iter {}]: {} :: {:?}",
            failure.architecture, failure.iteration, failure.reason, failure.instructions
        );
    }
    let json = serde_json::to_string_pretty(&report)?;
    if let Some(path) = out {
        std::fs::write(&path, &json).with_context(|| format!("write {}", path.display()))?;
        eprintln!("wrote {}", path.display());
    }
    if report.mismatches > 0 {
        std::process::exit(2);
    }
    Ok(())
}
