use anyhow::{Context, Result};
use revx_bench::{markdown_summary, run_all};
use std::path::PathBuf;

fn main() {
    if let Err(error) = run() {
        eprintln!("revx-bench error: {error:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let mut out: Option<PathBuf> = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--out" => {
                out = Some(PathBuf::from(
                    args.next().context("--out requires a file path")?,
                ));
            }
            "--help" | "-h" => {
                println!("usage: revx-bench [--out report.json]");
                return Ok(());
            }
            other => anyhow::bail!("unknown argument: {other}"),
        }
    }
    let report = run_all()?;
    println!("{}", markdown_summary(&report));
    let json = serde_json::to_string_pretty(&report)?;
    if let Some(path) = out {
        std::fs::write(&path, &json).with_context(|| format!("write {}", path.display()))?;
        eprintln!("wrote {}", path.display());
    } else {
        let default = PathBuf::from("revx-bench-report.json");
        std::fs::write(&default, &json).context("write revx-bench-report.json")?;
        eprintln!("wrote {}", default.display());
    }
    Ok(())
}
