use std::io::{self, Read};
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use huginn_core::{Report, diff, host, sarif};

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
        /// Print the full report as JSON.
        #[arg(long)]
        json: bool,
        /// Print the report in SARIF 2.1.0 format.
        #[arg(long, conflicts_with = "json")]
        sarif: bool,
    },

    /// Compare a saved baseline report to a fresh scan or another report.
    ///
    /// Hooks are matched by (class, kernel_ref) — the positional id is not stable.
    /// Exits 0 if clean, 1 on any difference, 2 on argument/IO error.
    Diff {
        /// Baseline report JSON file.
        baseline: PathBuf,
        /// Current report JSON file.  Omit to run a live scan (needs root).
        current: Option<PathBuf>,
        /// Output the diff as JSON instead of a human-readable summary.
        #[arg(long)]
        json: bool,
    },

    /// Show full detail for one hook from a saved report.
    ///
    /// Prints all observations with their raw data.
    /// Reads from REPORT_FILE, or from stdin when the file is omitted.
    Explain {
        /// Hook ID (e.g. h3).
        id: String,
        /// Report JSON file (defaults to stdin).
        report: Option<PathBuf>,
    },
}

/// Exit code for non-root or bad input.
const EXIT_BAD_INPUT: u8 = 2;
/// Exit code when diff finds differences.
const EXIT_DIFF: u8 = 1;

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Scan { json, sarif } => run_scan(json, sarif),
        Command::Diff {
            baseline,
            current,
            json,
        } => run_diff(baseline, current, json),
        Command::Explain { id, report } => run_explain(id, report),
    };
    match result {
        Ok(code) => code,
        Err(e) => {
            eprintln!("huginn: {e:#}");
            // 1 is reserved for "diff found differences", so errors use 2.
            ExitCode::from(EXIT_BAD_INPUT)
        }
    }
}

// ── scan ──────────────────────────────────────────────────────────────────────

fn run_scan(json_out: bool, sarif_out: bool) -> Result<ExitCode> {
    let euid = host::effective_uid().context("reading effective uid")?;
    if euid != 0 {
        eprintln!("huginn: scan needs root (running as uid {euid}); try: sudo huginn scan");
        return Ok(ExitCode::from(EXIT_BAD_INPUT));
    }

    let collectors = huginn_collectors::all();
    let report = huginn_core::scan(&collectors, host::host_info());

    if sarif_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&sarif::report_to_sarif(&report))?
        );
    } else if json_out {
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
    for warning in report.host_warnings() {
        println!("warning: {warning}");
    }
    println!("{} hooks", report.hooks.len());
    for hook in &report.hooks {
        let flags: Vec<_> = hook.flags.iter().map(|f| format!("{f:?}")).collect();
        let flag_str = if flags.is_empty() {
            String::new()
        } else {
            format!(" [{}]", flags.join(","))
        };
        let owner_str = hook
            .owner
            .as_ref()
            .and_then(|o| {
                o.vendor
                    .as_deref()
                    .or(o.package.as_deref())
                    .or(o.exe.as_deref())
            })
            .unwrap_or("-");
        println!(
            "  {:<6} {:?} {:?} {:?} {}{}",
            hook.id, hook.class, hook.kernel_ref, hook.verdict, owner_str, flag_str
        );
    }
    let sensitive = sensitive_uprobes(report);
    if !sensitive.is_empty() {
        println!("uprobes on functions that see secrets:");
        for line in sensitive {
            println!("  {line}");
        }
    }
    if !report.skipped.is_empty() {
        println!("{} checks skipped:", report.skipped.len());
        for s in &report.skipped {
            let part = if s.partial { " (partial)" } else { "" };
            let prefix = format!("{}: ", s.collector);
            let reason = s.reason.strip_prefix(&prefix).unwrap_or(&s.reason);
            println!("  {}{part}: {reason}", s.collector);
        }
    }
}

/// One line per uprobe on a function that sees TLS plaintext, credentials
/// or a shell's input: hook, what it sees, the function, the file, the
/// owner. Unreachable ones are left out: nothing hits them, so they see
/// nothing.
fn sensitive_uprobes(report: &Report) -> Vec<String> {
    report
        .hooks
        .iter()
        .filter(|h| h.class == huginn_core::HookClass::Uprobe)
        .filter(|h| !h.flags.iter().any(|f| matches!(f, huginn_core::Flag::Unreachable(_))))
        .filter_map(|h| {
            let what = h.props.get("capability")?.as_str()?;
            let prop = |k: &str| h.props.get(k).and_then(|v| v.as_str()).unwrap_or("?");
            let owner = h
                .owner
                .as_ref()
                .and_then(|o| o.vendor.as_deref().or(o.package.as_deref()).or(o.exe.as_deref()))
                .unwrap_or("-");
            Some(format!(
                "{:<6} {what:<14} {} in {}  {owner}",
                h.id,
                prop("symbol"),
                prop("path")
            ))
        })
        .collect()
}

// ── diff ──────────────────────────────────────────────────────────────────────

fn run_diff(
    baseline_path: PathBuf,
    current_path: Option<PathBuf>,
    json_out: bool,
) -> Result<ExitCode> {
    let baseline = load_report(&baseline_path)
        .with_context(|| format!("loading baseline {}", baseline_path.display()))?;

    let current = match current_path {
        Some(p) => load_report(&p).with_context(|| format!("loading current {}", p.display()))?,
        None => {
            let euid = host::effective_uid().context("reading effective uid")?;
            if euid != 0 {
                eprintln!(
                    "huginn: live diff needs root (running as uid {euid}); pass a current report file or run as root"
                );
                return Ok(ExitCode::from(EXIT_BAD_INPUT));
            }
            huginn_core::scan(&huginn_collectors::all(), host::host_info())
        }
    };

    let d = diff::compute(&baseline, &current);

    if json_out {
        println!("{}", serde_json::to_string_pretty(&d)?);
    } else {
        print_diff(&d);
    }

    if d.is_clean() {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::from(EXIT_DIFF))
    }
}

fn print_diff(d: &diff::Diff) {
    if d.is_clean() {
        println!("clean — no differences");
        return;
    }
    for h in &d.new_hooks {
        println!("+ {:?} {:?} verdict={:?}", h.class, h.kernel_ref, h.verdict);
    }
    for h in &d.removed_hooks {
        println!("- {:?} {:?}", h.class, h.kernel_ref);
    }
    for c in &d.changed {
        println!(
            "~ {:?} {:?} {:?}→{:?}",
            c.class, c.kernel_ref, c.old_verdict, c.new_verdict
        );
    }
}

fn load_report(path: &PathBuf) -> Result<Report> {
    let text = std::fs::read_to_string(path)?;
    let r: Report = serde_json::from_str(&text)?;
    Ok(r)
}

// ── explain ───────────────────────────────────────────────────────────────────

fn run_explain(id: String, report_path: Option<PathBuf>) -> Result<ExitCode> {
    let text = match report_path {
        Some(p) => {
            std::fs::read_to_string(&p).with_context(|| format!("reading {}", p.display()))?
        }
        None => {
            let mut buf = String::new();
            io::stdin()
                .read_to_string(&mut buf)
                .context("reading stdin")?;
            buf
        }
    };
    let report: Report = serde_json::from_str(&text).context("parsing report JSON")?;

    let hook = report.hooks.iter().find(|h| h.id == id).ok_or_else(|| {
        anyhow::anyhow!("hook '{id}' not found in report (available: {})", {
            let ids: Vec<_> = report.hooks.iter().map(|h| h.id.as_str()).collect();
            ids.join(", ")
        })
    })?;

    println!("id:           {}", hook.id);
    println!("class:        {:?}", hook.class);
    println!("kernel_ref:   {:?}", hook.kernel_ref);
    if let Some(ap) = &hook.attach_point {
        println!("attach_point: {ap}");
    }
    println!("verdict:      {:?}", hook.verdict);
    if let Some(why) = hook.props.get("inconsistency").and_then(|v| v.as_str()) {
        println!("  because:    {why}");
    }
    if !hook.flags.is_empty() {
        let flags: Vec<_> = hook.flags.iter().map(|f| format!("{f:?}")).collect();
        println!("flags:        {}", flags.join(", "));
    }
    if let Some(owner) = &hook.owner {
        println!("owner:");
        if !owner.pids.is_empty() {
            println!("  pids:    {:?}", owner.pids);
        }
        if let Some(exe) = &owner.exe {
            println!("  exe:     {exe}");
        }
        if let Some(sha) = &owner.exe_sha256 {
            println!("  sha256:  {sha}");
        }
        if let Some(pkg) = &owner.package {
            println!("  package: {pkg}");
        }
        if let Some(v) = &owner.vendor {
            println!("  vendor:  {v}");
        }
    }
    if !hook.observations.is_empty() {
        println!("observations: ({})", hook.observations.len());
        for obs in &hook.observations {
            println!("  source={} group={:?}", obs.source, obs.group);
            println!(
                "    {}",
                serde_json::to_string_pretty(&obs.raw)?.replace('\n', "\n    ")
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}
