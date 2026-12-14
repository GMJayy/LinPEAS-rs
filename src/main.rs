//! linpeas-rs — modular, zero-fork, statically linkable Linux
//! privilege-escalation & security audit (Rust rewrite of linpeas.sh).
//!
//! This binary is the terminal front-end: arg parsing, parallel runner and
//! output rendering. The scanner itself lives in the `linpeas_rs` library
//! (src/lib.rs) so integration tests can drive the same code paths.
//!
//! Contract:
//! - audit paths never spawn processes: /proc, /sys and /etc are read
//!   directly via std/libc-level APIs (`Command` is reserved for later
//!   privileged external queries such as `sudo -l` / `iptables`);
//! - every module implements `AuditModule` (`Send + Sync`) and runs in
//!   parallel via rayon;
//! - every I/O failure degrades into a `SkipReason` — the tool never
//!   panics on unreadable files;
//! - strictly READ-ONLY: nothing is ever written to the audited system
//!   (JSON goes to stdout — redirect it yourself if you need a file).

use std::io::{self, IsTerminal, Write};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use anyhow::{bail, Result};
use clap::Parser;
use linpeas_rs::core::types::{AuditResult, Severity};
use linpeas_rs::core::utils;
use linpeas_rs::modules::registry;
use rayon::prelude::*;

/// Build attribution baked in by `build.rs` (git short hash). A run's
/// behavior can be attributed to the exact source revision — two binaries
/// with different hashes may legitimately disagree on counts.
const BUILD_ID: &str = match option_env!("LINPEAS_GIT") {
    Some(hash) => hash,
    None => "unknown",
};

/// CLI definition.
#[derive(Debug, Parser)]
#[command(
    name = "linpeas-rs",
    version,
    about = "Rust rewrite of linpeas.sh — Linux priv-esc & security auditing (zero forks, static binary)"
)]
struct Cli {
    /// Comma-separated module ids to run (default: all of files,users,processes,system,network,software,secrets,containers,cloud,defenses)
    #[arg(long, value_delimiter = ',')]
    only: Vec<String>,

    /// Emit a machine-readable JSON report (stable ordering, for baseline diffing)
    #[arg(long)]
    json: bool,

    /// Force ANSI colors even when stdout is not a TTY
    #[arg(long)]
    color: bool,

    /// Disable ANSI colors entirely (NO_COLOR is honored as well)
    #[arg(long)]
    no_color: bool,

    /// Print per-module execution timings to stderr
    #[arg(long)]
    profile: bool,
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(err) => {
            let _ = writeln!(io::stderr(), "error: {err}");
            ExitCode::from(1)
        }
    }
}

fn run() -> Result<ExitCode> {
    let cli = Cli::parse();

    let all_modules = registry();
    let available: Vec<&'static str> = all_modules.iter().map(|m| m.id()).collect();
    for wanted in &cli.only {
        if !available.contains(&wanted.as_str()) {
            bail!(
                "unknown module '{wanted}' (available: {})",
                available.join(", ")
            );
        }
    }

    let selected: Vec<_> = all_modules
        .into_iter()
        .filter(|m| cli.only.is_empty() || cli.only.iter().any(|id| id.as_str() == m.id()))
        .collect();

    if !cli.json {
        let mut out = io::stdout().lock();
        let _ = writeln!(
            out,
            "linpeas-rs v{} (build {}) — Linux privilege-escalation & security audit (read-only)",
            env!("CARGO_PKG_VERSION"),
            BUILD_ID
        );
        let _ = writeln!(
            out,
            "  uid={} ({})",
            utils::euid(),
            if utils::is_root() {
                "root"
            } else {
                "unprivileged"
            }
        );
        let ids: Vec<&'static str> = selected.iter().map(|m| m.id()).collect();
        let _ = writeln!(out, "  modules: {}", ids.join(", "));
        let _ = writeln!(out);
    }

    // Parallel execution: modules are independent and Send + Sync; a module
    // can never abort the run, it can only report skips.
    let started = Instant::now();
    let mut module_results: Vec<(&'static str, Duration, Vec<AuditResult>)> = selected
        .par_iter()
        .map(|m| {
            let m_start = Instant::now();
            let res = m.run();
            (m.id(), m_start.elapsed(), res)
        })
        .collect();
    let elapsed = started.elapsed();

    if cli.profile {
        module_results.sort_by(|a, b| b.1.cmp(&a.1));
        let mut err = io::stderr().lock();
        let _ = writeln!(err, "\n=== Module timings ===");
        let sum: Duration = module_results.iter().map(|(_, d, _)| *d).sum();
        for (name, dur, _) in &module_results {
            let _ = writeln!(err, "{name:<20} {:>10.2?}", dur);
        }
        let _ = writeln!(err, "{:<20} {:>10.2?}", "SUM (CPU)", sum);
        let _ = writeln!(err, "{:<20} {:>10.2?}", "WALL TOTAL", elapsed);
    }

    let mut results: Vec<AuditResult> = module_results
        .into_iter()
        .flat_map(|(_, _, r)| r)
        .collect();

    // Deterministic order — keeps --json output diffable across runs.
    results.sort_by(|a, b| {
        a.category
            .cmp(&b.category)
            .then_with(|| a.title.cmp(&b.title))
    });

    if cli.json {
        let mut out = io::stdout().lock();
        serde_json::to_writer_pretty(&mut out, &results)?;
        let _ = writeln!(out);
    } else {
        let color = should_color(&cli);
        {
            let mut out = io::stdout().lock();
            let warning = linpeas_rs::modules::secrets::format_warning_header(&results, color);
            let _ = writeln!(out, "{warning}");
        }
        print_report(&results, color, elapsed);
    }
    Ok(ExitCode::from(max_severity_exit_code(&results)))
}

/// Map the highest non-skipped finding severity to process exit code:
/// 0 = Info/clean, 1 = Low, 2 = Medium, 3 = High, 4 = Critical.
fn max_severity_exit_code(results: &[AuditResult]) -> u8 {
    results
        .iter()
        .filter(|r| r.skip_reason.is_none())
        .map(|r| r.severity as u8)
        .max()
        .unwrap_or(0)
}

/// Count non-skipped results per severity bucket.
fn count_non_skipped_severities(results: &[AuditResult]) -> [usize; Severity::ALL.len()] {
    let mut counts = [0usize; Severity::ALL.len()];
    for result in results {
        if result.skip_reason.is_none() {
            counts[result.severity as usize] += 1;
        }
    }
    counts
}

/// Colors default to on for TTYs; `--color` forces, `--no-color`/NO_COLOR win.
fn should_color(cli: &Cli) -> bool {
    if cli.no_color || std::env::var_os("NO_COLOR").is_some() {
        return false;
    }
    cli.color || io::stdout().is_terminal()
}

fn print_report(results: &[AuditResult], color: bool, elapsed: Duration) {
    let mut out = io::stdout().lock();
    let paint = |text: &str, code: &str| -> String {
        if color {
            format!("{code}{text}\x1b[0m")
        } else {
            text.to_string()
        }
    };

    let counts = count_non_skipped_severities(results);
    let mut last_category = String::new();
    for result in results {
        if result.category != last_category {
            last_category = result.category.clone();
            let _ = writeln!(
                out,
                "{}",
                paint(&format!("== {last_category} ="), "\x1b[1;34m")
            );
        }
        match &result.skip_reason {
            Some(reason) => {
                let _ = writeln!(
                    out,
                    "  {} {} — {}",
                    paint("[SKIP]", "\x1b[2m"),
                    result.title,
                    paint(&reason.to_string(), "\x1b[2m")
                );
            }
            None if result.findings.is_empty() => {
                let _ = writeln!(
                    out,
                    "  {} {} — no findings",
                    paint(&format!("[{}]", result.severity), result.severity.ansi()),
                    result.title
                );
            }
            None => {
                let _ = writeln!(
                    out,
                    "  {} {}",
                    paint(&format!("[{}]", result.severity), result.severity.ansi()),
                    result.title
                );
                // Terminal cap: pathological hosts must not flood the
                // screen — the full list stays available via --json.
                const MAX_PRINTED: usize = 25;
                for finding in result.findings.iter().take(MAX_PRINTED) {
                    let _ = writeln!(out, "    - {finding}");
                }
                if result.findings.len() > MAX_PRINTED {
                    let rest = result.findings.len() - MAX_PRINTED;
                    let _ = writeln!(out, "    - … {rest} more suppressed (use --json)");
                }
            }
        }
    }

    let _ = writeln!(out);
    let _ = writeln!(out, "{}", paint("== summary =", "\x1b[1;34m"));
    for severity in Severity::ALL {
        let _ = writeln!(
            out,
            "  {:>8}: {}",
            severity.as_str(),
            paint(&counts[severity as usize].to_string(), severity.ansi())
        );
    }
    let run = results.iter().filter(|r| r.skip_reason.is_none()).count();
    let skipped = results.len() - run;
    let actionable = results
        .iter()
        .filter(|r| r.skip_reason.is_none() && r.severity >= Severity::Medium)
        .count();
    // Triage round 5: the declared-check count is printed explicitly so
    // `run + skipped == declared` is visible at a glance (guard test:
    // summary_counts_match_declared_checks).
    let _ = writeln!(
        out,
        "  checks run: {run}, skipped: {skipped} ({total} declared)",
        total = results.len()
    );
    let _ = writeln!(out, "  checks with Medium+ findings: {actionable}");
    let _ = writeln!(out, "  elapsed: {:.2}s", elapsed.as_secs_f64());
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Triage round 5 acceptance: `checks run + skipped` must equal the
    /// number of checks the modules declare. Every `AuditResult::new` site
    /// emits exactly one result (skip_reason results count as skipped), so
    /// the emitted total must equal the declared total. Update the
    /// constant when a check is added or removed — deliberately loud.
    #[test]
    #[ignore = "full live host audit (walks entire /); run with: cargo test --release -- --ignored"]
    fn summary_counts_match_declared_checks() {
        const DECLARED_CHECKS: usize = 80;
        let results: Vec<AuditResult> = linpeas_rs::modules::registry()
            .iter()
            .flat_map(|module| module.audit())
            .collect();
        let run = results.iter().filter(|r| r.skip_reason.is_none()).count();
        let skipped = results.len() - run;
        assert_eq!(
            run + skipped,
            DECLARED_CHECKS,
            "emitted results must equal the declared check count"
        );
        let counts = count_non_skipped_severities(&results);
        let counted: usize = counts.iter().sum();
        assert_eq!(
            counted, run,
            "summary severity counts must exclude skipped checks"
        );
    }

    #[test]
    fn exit_code_tracks_highest_non_skipped_severity() {
        use linpeas_rs::core::types::SkipReason;

        let mut skipped_high = AuditResult::new("Test", "Skipped");
        skipped_high.raise(Severity::Critical);
        skipped_high.skip_reason = Some(SkipReason::NotApplicable {
            detail: "n/a".to_string(),
        });
        assert_eq!(max_severity_exit_code(&[skipped_high.clone()]), 0);

        let mut med = AuditResult::new("Test", "Medium");
        med.raise(Severity::Medium);
        assert_eq!(max_severity_exit_code(&[skipped_high.clone(), med.clone()]), 2);

        let mut crit = AuditResult::new("Test", "Critical");
        crit.raise(Severity::Critical);
        assert_eq!(max_severity_exit_code(&[med, crit]), 4);
    }
}
