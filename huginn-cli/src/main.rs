use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use huginn_core::{Report, host};

/// Census of everything that can observe or change execution in the running kernel.
#[derive(Parser)]
#[command(name = "huginn", version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Inventory kernel hooks on this host (read-only, needs root).
    Scan {
        /// Print the full report as JSON instead of a summary.
        #[arg(long)]
        json: bool,
    },
}

/// Exit code when not running as root, distinct from runtime errors (1).
const EXIT_NOT_ROOT: u8 = 2;

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Scan { json } => match run_scan(json) {
            Ok(code) => code,
            Err(e) => {
                eprintln!("huginn: {e:#}");
                ExitCode::FAILURE
            }
        },
    }
}

fn run_scan(json: bool) -> Result<ExitCode> {
    let euid = host::effective_uid().context("reading effective uid")?;
    if euid != 0 {
        // Without root, /proc/kallsyms hides BPF symbols and zeroes addresses, and tracefs
        // is unreadable, so a partial scan would look cleaner than the host really is.
        eprintln!("huginn: scan needs root (running as uid {euid}); try: sudo huginn scan");
        return Ok(ExitCode::from(EXIT_NOT_ROOT));
    }

    let collectors = huginn_collectors::all();
    let report = huginn_core::scan(&collectors, host::host_info());

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print_summary(&report);
    }
    Ok(ExitCode::SUCCESS)
}

fn print_summary(report: &Report) {
    let host = &report.host;
    println!(
        "host {}  kernel {}  lockdown {}",
        host.hostname.as_deref().unwrap_or("?"),
        host.kernel_release.as_deref().unwrap_or("?"),
        host.lockdown.as_deref().unwrap_or("unknown"),
    );
    println!("{} hooks", report.hooks.len());
    for hook in &report.hooks {
        println!(
            "  {:<6} {:?} {:?} {:?}",
            hook.id, hook.class, hook.kernel_ref, hook.verdict
        );
    }
    if !report.skipped.is_empty() {
        println!("{} checks skipped:", report.skipped.len());
        for s in &report.skipped {
            println!("  {}: {}", s.collector, s.reason);
        }
    }
}
