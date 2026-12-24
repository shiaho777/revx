use anyhow::{Context, Result};
use revx_verify::fuzz::{FuzzConfig, run_campaign, run_fixtures, write_fixtures};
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
    let mut emit_fixtures: Option<PathBuf> = None;
    let mut replay_fixtures: Option<PathBuf> = None;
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
            "--emit-fixtures" => {
                emit_fixtures = Some(PathBuf::from(
                    args.next()
                        .context("--emit-fixtures requires a directory path")?,
                ));
            }
            "--fixtures" => {
                replay_fixtures = Some(PathBuf::from(
                    args.next()
                        .context("--fixtures requires a directory path")?,
                ));
            }
            "--help" | "-h" => {
                println!(
                    "usage: revx-fuzz [--iterations N] [--seed N] [--max-failures N] [--max-steps N] [--out report.json] [--emit-fixtures DIR] [--fixtures DIR]"
                );
                return Ok(());
            }
            other => anyhow::bail!("unknown argument: {other}"),
        }
    }
    if let Some(directory) = replay_fixtures {
        let fixture_report = run_fixtures(&directory)?;
        println!(
            "revx-fuzz fixtures dir={} total={} matched={} failed={}",
            directory.display(),
            fixture_report.total,
            fixture_report.matched,
            fixture_report.failed
        );
        for failure in &fixture_report.failures {
            println!("fixture failure: {failure}");
        }
        if fixture_report.failed > 0 {
            std::process::exit(2);
        }
        return Ok(());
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
    if let Some(directory) = emit_fixtures {
        let written = write_fixtures(&report, &directory)
            .with_context(|| format!("write fixtures to {}", directory.display()))?;
        println!("fixtures written={} dir={}", written, directory.display());
    }
    if report.mismatches > 0 {
        std::process::exit(2);
    }
    Ok(())
}
