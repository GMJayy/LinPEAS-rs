//! processes.rs — scheduled tasks, systemd timers and running-process scan.
//!
//! Implemented: /etc/crontab, /etc/cron.d, /etc/cron.{hourly,daily,weekly,
//! monthly}, cron spool directories, custom systemd timer units and a
//! /proc-based process scan (EDR/AV detection, root processes with
//! world-writable cwd, credential-like command-line arguments) — all read
//! directly from disk, no `crontab` / `systemctl` / `ps` forks.
//!
//! False-positive controls: distribution-standard cron jobs (anacron,
//! e2scrub, sysstat, run-parts...) are aggregated into one line per file
//! instead of being dumped verbatim — the entries worth reading are the
//! non-standard ones.

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::core::scoring::{self, RiskScore};
use crate::core::types::{AuditError, AuditModule, AuditResult, Severity, SkipReason};
use crate::core::utils;

pub struct ProcessesModule;

/// Cap on listed findings per check.
const MAX_LISTED: usize = 40;

/// Non-empty, non-comment line.
fn is_active_cron_line(line: &str) -> bool {
    let line = line.trim();
    !line.is_empty() && !line.starts_with('#')
}

/// Distribution-standard cron markers. A line matching one of these is
/// aggregated rather than listed — matching on distinctive substrings only,
/// never on bare generic words.
const STANDARD_CRON_MARKERS: &[&str] = &[
    "run-parts",
    "anacron",
    "e2scrub",
    "sessionclean",
    "sysstat",
    "debian-sa1",
    "sa1 ",
    "sa2 ",
    "invoke-rc.d",
    "logrotate",
    "apt-",
    "aptitude",
    "apt-get",
    "apt.systemd.daily",
    "dpkg",
    "popularity-contest",
    "mlocate",
    "plocate",
    "fstrim",
    "man-db",
    "cracklib",
    "certbot",
    "unattended-upgrades",
    "test -x /usr/sbin/anacron",
    "test -e /run/systemd/system",
    "/usr/lib/php/",
];

pub fn is_standard_cron_job(line: &str) -> bool {
    let lower = line.to_lowercase();
    STANDARD_CRON_MARKERS.iter().any(|marker| lower.contains(marker))
}

/// Cron command-part analysis for the 6-field layout (`m h dom mon dow user
/// command`) and `@reboot user command` lines. Returns (severity, reason)
/// for the two classic primitives:
/// - a wildcard in the *command* arguments (tar/rsync/zip argument
///   injection into a root job);
/// - a relative command path (resolves through the cron PATH).
pub fn cron_command_risk(line: &str) -> Option<(Severity, &'static str)> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    let start = if line.trim_start().starts_with('@') { 2 } else { 6 };
    if tokens.len() <= start {
        return None; // environment assignment or too short to be a job
    }
    let command = &tokens[start..];
    if command
        .iter()
        .any(|tok| tok.contains('*') || tok.contains('?'))
    {
        return Some((
            Severity::Medium,
            "wildcard in cron command — argument injection into a root job",
        ));
    }
    let first = command[0];
    if !first.starts_with('/') && !is_shell_builtin_word(first) {
        return Some((
            Severity::Low,
            "relative command path — resolves through the cron PATH",
        ));
    }
    None
}

/// Words that legitimately start cron commands without an absolute path.
fn is_shell_builtin_word(word: &str) -> bool {
    matches!(
        word,
        "test" | "[" | "cd" | "exec" | "command" | "true" | "false" | ":" | "echo" | "set"
            | "export" | "umask" | "ulimit" | "trap" | "source" | "."
    )
}

/// /etc/cron.{hourly,daily,...} scripts that ship with distributions.
const STANDARD_PERIODIC_SCRIPTS: &[&str] = &[
    "0anacron",
    "anacron",
    "apport",
    "apt",
    "apt-compat",
    "aptitude",
    "apt-listchanges",
    "bsdmainutils",
    "cracklib-runtime",
    "dpkg",
    "e2scrub_all",
    "fstrim",
    "logrotate",
    "man-db",
    "mlocate",
    "plocate",
    "passwd",
    "phpsessionclean",
    "popularity-contest",
    "sysstat",
];

/// Endpoint-change detection tools masquerading as EDR/AV process names
/// (comm is truncated to 15 chars by the kernel, so match short names).
const EDR_AV_PROCESSES: &[&str] = &[
    "clamd",
    "freshclam",
    "falcond",
    "csfalconservice",
    "sophos",
    "savscan",
    "sav-protect",
    "mfesensor",
    "masvc",
    "macmnsvc",
    "mcafee",
    "avp",
    "kav",
    "esets",
    "avast",
    "avg",
    "symantec",
    "norton",
    "cylance",
    "sentinelone",
    "s1-agent",
    "s1-service",
    "defender",
];

/// Environment/CLI credential argument markers (values are never shown).
const CMDLINE_CRED_MARKERS: &[&str] = &["password", "passwd=", "pass=", "pwd=", "secret", "token=", "api_key"];

impl AuditModule for ProcessesModule {
    fn id(&self) -> &'static str {
        "processes"
    }

    fn audit(&self) -> Vec<AuditResult> {
        vec![
            self.check_crontab(),
            self.check_cron_d(),
            self.check_periodic_dirs(),
            self.check_cron_spool(),
            self.check_at_jobs(),
            self.check_systemd_timers(),
            self.check_processes(),
            self.check_proc_binaries(),
        ]
    }
}

impl ProcessesModule {
    /// Flag a cron *file* whose permissions/ownership are dangerous.
    /// Severity comes from the contextual risk scorer; the target is stat'd
    /// following symlinks (`follow_metadata`) so a symlinked cron file is
    /// judged by its real target.
    fn flag_cron_file(&self, res: &mut AuditResult, path: &Path) {
        let Ok(meta) = utils::follow_metadata(path) else {
            return;
        };
        let mode = meta.permissions().mode();
        let euid = utils::euid();
        let groups = utils::process_groups();
        let world_writable = utils::is_world_writable(&meta);
        let group_writable = utils::auditor_group_writable(mode, meta.gid(), &groups, euid);
        let foreign_owner = meta.uid() != 0;
        if !world_writable && !group_writable && !foreign_owner {
            return;
        }
        // Name a symlinked cron file's target — judging the target while
        // showing the link keeps the evidence complete.
        let link_note = match std::fs::read_link(path) {
            Ok(target) => format!(" (symlink → {})", target.display()),
            Err(_) => String::new(),
        };
        let mut score = RiskScore::new();
        score.add(scoring::CRON_ROOT_BASE, "root-scheduled");
        if foreign_owner {
            score.add(scoring::CRON_FOREIGN_OWNER_BONUS, "foreign-owner");
        }
        if world_writable {
            score.add(scoring::CRON_WORLD_WRITABLE_BONUS, "world-writable");
        } else if group_writable {
            score.add(scoring::CRON_WORLD_WRITABLE_BONUS, "group-writable");
        }
        res.push(format!(
            "{}{} (uid {}, {}) — {}",
            path.display(),
            link_note,
            meta.uid(),
            utils::mode_string(meta.permissions().mode()),
            score.summary()
        ));
        res.raise(score.severity());
    }

    /// PATH= line inside a cron file: every element must not be
    /// world-writable (and must not be relative).
    fn check_cron_path_line(&self, res: &mut AuditResult, file: &str, line: &str) {
        let Some((_key, value)) = line.split_once('=') else {
            return;
        };
        for entry in value.split(':') {
            let mut score = RiskScore::new();
            score.add(scoring::CRON_ROOT_BASE, "root-scheduled");
            if entry.is_empty() || !entry.starts_with('/') {
                score.add(scoring::CRON_PATH_ELEMENT_BONUS, "relative-path-element");
                res.push(format!(
                    "{file}: relative/empty PATH element '{entry}' in cron environment — {}",
                    score.summary()
                ));
                res.raise(score.severity());
                continue;
            }
            if let Ok(meta) = utils::follow_metadata(Path::new(entry)) {
                if meta.is_dir() && utils::is_world_writable(&meta) {
                    score.add(scoring::CRON_PATH_ELEMENT_BONUS, "writable-path-element");
                    res.push(format!(
                        "{file}: cron PATH entry '{entry}' is world-writable ({}) — root jobs execute attacker-controlled binaries; {}",
                        utils::mode_string(meta.permissions().mode()),
                        score.summary()
                    ));
                    res.raise(score.severity());
                }
            }
        }
    }

    fn check_crontab(&self) -> AuditResult {
        const CRONTAB: &str = "/etc/crontab";
        let mut res = AuditResult::new("Cron", "System crontab (/etc/crontab)");

        self.flag_cron_file(&mut res, Path::new(CRONTAB));

        match utils::for_each_line(Path::new(CRONTAB), |line| {
            if !is_active_cron_line(line) {
                return;
            }
            let trimmed = line.trim();
            if trimmed.starts_with("PATH") {
                self.check_cron_path_line(&mut res, CRONTAB, trimmed);
            } else if is_standard_cron_job(trimmed) {
                // aggregated — the standard scaffolding of a distro crontab
            } else {
                res.push(trimmed.to_string());
                if let Some((severity, reason)) = cron_command_risk(trimmed) {
                    res.push(format!("  ↳ {reason}: {trimmed}"));
                    res.raise(severity);
                }
            }
        }) {
            Ok(()) => {
                if res.findings.is_empty() {
                    res.push("only distribution-standard entries present".to_string());
                }
            }
            Err(err) => {
                if res.findings.is_empty() {
                    res.skip_reason = Some(err.skip_reason());
                } else {
                    res.push(format!("(partial scan: {err})"));
                }
            }
        }
        res
    }

    fn check_cron_d(&self) -> AuditResult {
        let mut res = AuditResult::new("Cron", "/etc/cron.d entries");
        let dir = Path::new("/etc/cron.d");

        match utils::follow_metadata(dir) {
            Ok(meta) => {
                if utils::is_world_writable(&meta) {
                    res.push(format!(
                        "/etc/cron.d is world-writable ({}) — critical",
                        utils::mode_string(meta.permissions().mode())
                    ));
                    res.raise(Severity::Critical);
                }
            }
            Err(err) => {
                res.skip_reason = Some(err.skip_reason());
                return res;
            }
        }

        match fs::read_dir(dir) {
            Ok(entries) => {
                let mut files: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
                files.sort();
                for file in &files {
                    self.flag_cron_file(&mut res, file);
                    let mut standard = 0usize;
                    let mut non_standard = 0usize;
                    // Unreadable fragment files are skipped silently — the
                    // normal case for an unprivileged auditor.
                    let _ = utils::for_each_line(file, |line| {
                        if !is_active_cron_line(line) {
                            return;
                        }
                        let trimmed = line.trim();
                        if trimmed.starts_with("PATH") {
                            self.check_cron_path_line(&mut res, &file.display().to_string(), trimmed);
                        } else if is_standard_cron_job(trimmed) {
                            standard += 1;
                        } else {
                            non_standard += 1;
                            res.push(format!("{}: {}", file.display(), trimmed));
                            if let Some((severity, reason)) = cron_command_risk(trimmed) {
                                res.push(format!("  ↳ {reason}"));
                                res.raise(severity);
                            }
                        }
                    });
                    if standard > 0 && non_standard == 0 {
                        res.push(format!("{}: {standard} distribution-standard jobs (not listed)", file.display()));
                    }
                }
                if res.findings.is_empty() {
                    res.push("(no readable fragment files)".to_string());
                }
            }
            Err(err) => {
                if res.findings.is_empty() {
                    res.skip_reason = Some(AuditError::from_io(dir, err).skip_reason());
                }
            }
        }
        res
    }

    /// /etc/cron.hourly|daily|weekly|monthly: world-writable state and
    /// non-standard script names.
    fn check_periodic_dirs(&self) -> AuditResult {
        let mut res = AuditResult::new("Cron", "Periodic script directories (/etc/cron.[dmwy])");

        for unit in ["hourly", "daily", "weekly", "monthly"] {
            let dir = Path::new("/etc/cron.d").with_file_name(format!("cron.{unit}"));
            let Ok(entries) = fs::read_dir(&dir) else {
                continue; // layout not present — normal
            };
            if let Ok(meta) = utils::follow_metadata(&dir) {
                if utils::is_world_writable(&meta) {
                    res.push(format!(
                        "{} is world-writable ({}) — root runs every script inside",
                        dir.display(),
                        utils::mode_string(meta.permissions().mode())
                    ));
                    res.raise(Severity::Critical);
                }
            }

            let mut names: Vec<String> = entries.flatten().map(|e| e.file_name().to_string_lossy().to_string()).collect();
            names.sort();
            for name in &names {
                let path = dir.join(name);
                let Ok(meta) = utils::follow_metadata(&path) else {
                    // Broken symlink or unreadable target: evidence, not a
                    // silent skip.
                    if let Ok(lmeta) = utils::symlink_metadata(&path) {
                        if lmeta.file_type().is_symlink() {
                            res.push(format!(
                                "non-standard {unit} script: {} (broken symlink target)",
                                path.display()
                            ));
                        }
                    }
                    continue;
                };
                // Symlink transparency: periodic entries are often symlinks
                // — the target is judged, but the link itself is named.
                let link_note = match std::fs::read_link(&path) {
                    Ok(target) => format!(" (symlink → {})", target.display()),
                    Err(_) => String::new(),
                };
                if utils::is_world_writable(&meta) {
                    res.push(format!(
                        "{}{} is world-writable (uid {}, {}) — root runs it periodically",
                        path.display(),
                        link_note,
                        meta.uid(),
                        utils::mode_string(meta.permissions().mode())
                    ));
                    res.raise(Severity::High);
                    continue; // one line per script — no duplicate listing
                }
                if !STANDARD_PERIODIC_SCRIPTS.contains(&name.as_str()) && !name.starts_with('.') {
                    res.push(format!("non-standard {unit} script: {}{}", path.display(), link_note));
                }
            }
        }

        if res.findings.is_empty() {
            res.push("no non-standard periodic scripts found".to_string());
        }
        res
    }

    /// Debian layout: /var/spool/cron/crontabs; RHEL layout: /var/spool/cron.
    fn check_cron_spool(&self) -> AuditResult {
        let mut res = AuditResult::new("Cron", "User crontab spool (/var/spool/cron)");
        let candidates = ["/var/spool/cron/crontabs", "/var/spool/cron"];

        for candidate in candidates {
            let dir = Path::new(candidate);
            let meta = match utils::follow_metadata(dir) {
                Ok(meta) => meta,
                Err(_) => continue, // try the next layout
            };
            if !meta.is_dir() {
                continue;
            }
            if utils::is_world_writable(&meta) {
                res.push(format!(
                    "{candidate} is world-writable ({}) — users could replace each other's crontabs",
                    utils::mode_string(meta.permissions().mode())
                ));
                res.raise(Severity::Critical);
            }
            match fs::read_dir(dir) {
                Ok(entries) => {
                    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
                    paths.sort();
                    for path in paths {
                        res.push(format!("user crontab: {}", path.display()));
                    }
                    if res.findings.is_empty() {
                        res.push("(spool readable but empty)".to_string());
                    }
                    return res;
                }
                Err(err) => {
                    // Preserve any Critical world-writable finding instead of
                    // hiding it behind SkipReason.
                    if res.findings.is_empty() {
                        res.skip_reason = Some(AuditError::from_io(dir, err).skip_reason());
                    } else {
                        res.push(format!("({candidate} contents unreadable: {err})"));
                    }
                    return res;
                }
            }
        }

        if res.findings.is_empty() && res.skip_reason.is_none() {
            res.skip_reason = Some(SkipReason::NotApplicable {
                detail: "no cron spool directory found".to_string(),
            });
        }
        res
    }

    /// `at` job spool — same exposure logic as the cron spool.
    fn check_at_jobs(&self) -> AuditResult {
        let mut res = AuditResult::new("Cron", "at job spool (/var/spool/cron/atjobs)");
        let candidates = ["/var/spool/cron/atjobs", "/var/spool/at"];

        for candidate in candidates {
            let dir = Path::new(candidate);
            let meta = match utils::follow_metadata(dir) {
                Ok(meta) => meta,
                Err(_) => continue,
            };
            if !meta.is_dir() {
                continue;
            }
            if utils::is_world_writable(&meta) {
                res.push(format!(
                    "{candidate} is world-writable ({}) — scheduled jobs replaceable",
                    utils::mode_string(meta.permissions().mode())
                ));
                res.raise(Severity::Critical);
            }
            match fs::read_dir(dir) {
                Ok(entries) => {
                    let count = entries.flatten().count();
                    res.push(if count == 0 {
                        format!("{candidate} readable but empty")
                    } else {
                        format!("{count} at job(s) queued in {candidate}")
                    });
                    return res;
                }
                Err(err) => {
                    if res.findings.is_empty() {
                        res.skip_reason = Some(AuditError::from_io(dir, err).skip_reason());
                    } else {
                        res.push(format!("({candidate} contents unreadable: {err})"));
                    }
                    return res;
                }
            }
        }

        if res.findings.is_empty() && res.skip_reason.is_none() {
            res.skip_reason = Some(SkipReason::NotApplicable {
                detail: "no at spool directory found (at not installed?)".to_string(),
            });
        }
        res
    }

    fn check_systemd_timers(&self) -> AuditResult {
        let mut res = AuditResult::new("Cron", "Custom systemd timer units (/etc/systemd/system)");
        let dir = Path::new("/etc/systemd/system");

        match fs::read_dir(dir) {
            Ok(entries) => {
                let mut timers: Vec<PathBuf> = entries
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| {
                        p.extension()
                            .and_then(|ext| ext.to_str())
                            .map(|ext| ext == "timer")
                            .unwrap_or(false)
                    })
                    .collect();
                timers.sort();
                for timer in &timers {
                    if let Ok(meta) = utils::follow_metadata(timer) {
                        if utils::is_world_writable(&meta) {
                            res.push(format!(
                                "{} is world-writable ({})",
                                timer.display(),
                                utils::mode_string(meta.permissions().mode())
                            ));
                            res.raise(Severity::High);
                        }
                    }
                    res.push(timer.display().to_string());
                }
                if timers.is_empty() {
                    res.skip_reason = Some(SkipReason::NotApplicable {
                        detail: "no custom timer units installed".to_string(),
                    });
                }
            }
            Err(err) => {
                res.skip_reason = Some(AuditError::from_io(dir, err).skip_reason());
            }
        }
        res
    }

    /// Root process binaries: world-writable / auditor-writable / deleted.
    /// Overwriting the binary of a *running root process* yields root on the
    /// next execution; `(deleted)` exes are orphaned code (update races,
    /// malware artifacts). All procfs reads — no `lsof` fork.
    fn check_proc_binaries(&self) -> AuditResult {
        let mut res = AuditResult::new("Processes", "Root process binaries (writable / deleted)");
        let euid = utils::euid();
        let groups = utils::process_groups();
        let mut scanned = 0usize;
        let mut flagged = 0usize;

        let Ok(pids) = fs::read_dir("/proc") else {
            res.skip_reason = Some(SkipReason::NotApplicable {
                detail: "/proc is not readable".to_string(),
            });
            return res;
        };

        let mut sorted_pids: Vec<(u32, PathBuf)> = pids
            .flatten()
            .filter_map(|e| {
                let pid = e.file_name().to_str()?.parse::<u32>().ok()?;
                Some((pid, e.path()))
            })
            .collect();
        sorted_pids.sort_by_key(|(pid, _)| *pid);

        for (pid, proc_dir) in sorted_pids {
            let exe_target = match fs::read_link(proc_dir.join("exe")) {
                Ok(target) => target,
                Err(_) => continue, // permission denied or exited — normal
            };
            // The `(deleted)` marker means the binary no longer exists on
            // disk — stat would always fail here, so this check MUST come
            // before follow_metadata.
            if let Some(path) = exe_target.to_str().and_then(|p| p.strip_suffix(" (deleted)")) {
                let comm = fs::read_to_string(proc_dir.join("comm"))
                    .map(|c| c.trim().to_string())
                    .unwrap_or_default();
                res.push(format!(
                    "process {comm} (pid {pid}) runs a deleted binary: {path} — orphaned executable"
                ));
                res.raise(Severity::Medium);
                flagged += 1;
                scanned += 1;
                continue;
            }
            let meta = match utils::follow_metadata(&exe_target) {
                Ok(meta) => meta,
                Err(_) => continue, // binary vanished between readlink & stat
            };
            scanned += 1;

            let comm = fs::read_to_string(proc_dir.join("comm"))
                .map(|c| c.trim().to_string())
                .unwrap_or_default();
            // The *process* effective uid (from /proc/<pid>/status), not the
            // binary file's owner: a root process may run a user-owned
            // binary, and that is exactly a target worth flagging.
            let uid = parse_status_uid(&fs::read_to_string(proc_dir.join("status")).unwrap_or_default())
                .unwrap_or_else(|| meta.uid());
            let mode = meta.permissions().mode();
            let path = exe_target.display().to_string();

            if uid != 0 {
                continue; // only root processes are escalation targets
            }
            let group_writable = utils::auditor_group_writable(mode, meta.gid(), &groups, euid);
            let owner_writable = utils::auditor_owner_writable(mode, meta.uid(), euid);
            if utils::is_world_writable(&meta) || group_writable || owner_writable {
                let why = if utils::is_world_writable(&meta) {
                    "world-writable"
                } else if owner_writable {
                    "writable by the auditor (owner)"
                } else {
                    "writable by the auditor's group"
                };
                res.push(format!(
                    "root process {comm} (pid {pid}) executes a {why} binary: {path} ({}) — binary swap yields root",
                    utils::mode_string(mode)
                ));
                res.raise(Severity::Critical);
                flagged += 1;
            }
        }

        if flagged == 0 {
            res.push(format!(
                "{scanned} process binaries inspected — none writable or deleted"
            ));
        }
        res
    }

    /// /proc scan: EDR/AV presence, root processes with world-writable cwd,
    /// and credential-like command-line arguments. `cmdline` of *any* user's
    /// process is world-readable via procfs — a well-known leak class.
    fn check_processes(&self) -> AuditResult {
        let mut res = AuditResult::new("Processes", "Running processes of interest (/proc)");
        let mut scanned = 0usize;
        let mut flagged = 0usize;

        let Ok(pids) = fs::read_dir("/proc") else {
            res.skip_reason = Some(SkipReason::NotApplicable {
                detail: "/proc is not readable".to_string(),
            });
            return res;
        };

        let mut sorted_pids: Vec<(u32, PathBuf)> = pids
            .flatten()
            .filter_map(|e| {
                let pid = e.file_name().to_str()?.parse::<u32>().ok()?;
                Some((pid, e.path()))
            })
            .collect();
        sorted_pids.sort_by_key(|(pid, _)| *pid);

        for (pid, proc_dir) in sorted_pids {
            scanned += 1;

            let comm = fs::read_to_string(proc_dir.join("comm"))
                .map(|c| c.trim().to_string())
                .unwrap_or_default();
            let uid = utils::follow_metadata(&proc_dir).map(|m| m.uid()).unwrap_or(0);

            if EDR_AV_PROCESSES.contains(&comm.as_str()) {
                res.push(format!("EDR/AV process detected: {comm} (pid {pid}, uid {uid})"));
                flagged += 1;
            }

            // Root processes sitting in a world-writable directory execute
            // relative paths from attacker-controlled ground.
            if uid == 0 {
                if let Ok(cwd) = fs::read_link(proc_dir.join("cwd")) {
                    if let Ok(meta) = utils::follow_metadata(&cwd) {
                        if meta.is_dir()
                            && utils::is_world_writable(&meta)
                            && meta.permissions().mode() & utils::STICKY == 0
                        {
                            res.push(format!(
                                "uid-0 process {comm} (pid {pid}) runs inside world-writable cwd: {}",
                                cwd.display()
                            ));
                            res.raise(Severity::High);
                            flagged += 1;
                        }
                    }
                }
            }

            // Credential-like arguments leak secrets to every local user.
            if let Ok(cmdline) = utils::read_bytes_small(&proc_dir.join("cmdline"), 8 * 1024) {
                let args: Vec<String> = cmdline
                    .split(|b| *b == 0)
                    .filter(|a| !a.is_empty())
                    .map(|a| String::from_utf8_lossy(a).to_string())
                    .collect();
                if let Some((_, marker)) = args
                    .iter()
                    .skip(1)
                    .find_map(|arg| {
                        let lower = arg.to_lowercase();
                        CMDLINE_CRED_MARKERS
                            .iter()
                            .find(|m| lower.contains(*m))
                            .map(|m| (arg, *m))
                    })
                {
                    if flagged < MAX_LISTED {
                        // The argument value is NEVER shown — not even a
                        // prefix: `mysql -u root -pSup3rS3cr3t` would leak
                        // `mysql -u root -pSup3rS3…` through a "masked"
                        // preview. Only the matched marker is reported.
                        res.push(format!(
                            "{comm} (pid {pid}, uid {uid}) — credential-like argument (matched '{marker}', value not shown)"
                        ));
                    }
                    res.raise(Severity::Medium);
                    flagged += 1;
                }
            }
        }

        if flagged == 0 {
            res.push(format!("{scanned} processes scanned, nothing of interest found"));
        }
        res
    }
}

/// Effective uid from a `/proc/<pid>/status` text (`Uid:` line, second
/// field). `None` when unreadable or malformed.
fn parse_status_uid(status: &str) -> Option<u32> {
    status
        .lines()
        .find(|l| l.starts_with("Uid:"))
        .and_then(|l| l.split_whitespace().nth(2))
        .and_then(|v| v.parse().ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_effective_uid_from_status() {
        // Pre-fix: the binary file's OWNER was used instead of the
        // process uid — root processes running user-owned binaries
        // were silently skipped.
        let status = "Name:\tsshd\nUid:\t1000\t0\t0\t0\nGid:\t0\t0\t0\t0\n";
        assert_eq!(parse_status_uid(status), Some(0)); // effective = 2nd field
        assert_eq!(parse_status_uid("Uid:\t1000\t1000\t1000\t1000\n"), Some(1000));
        assert_eq!(parse_status_uid("Name:\tfoo\n"), None);
        // Malformed effective-uid field → None.
        assert_eq!(parse_status_uid("Uid:\t0\tgarbage\t0\t0\n"), None);
        assert_eq!(parse_status_uid(""), None);
    }

    #[test]
    fn active_cron_line_filtering() {
        assert!(is_active_cron_line("*/5 * * * * root /usr/local/bin/job"));
        assert!(is_active_cron_line("@reboot root /usr/local/bin/bootjob"));
        assert!(is_active_cron_line("SHELL=/bin/sh"));
        assert!(!is_active_cron_line("# comment"));
        assert!(!is_active_cron_line("   "));
    }

    #[test]
    fn world_writable_directory_fixture() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        let meta = std::fs::symlink_metadata(dir.path()).unwrap();
        assert!(utils::is_world_writable(&meta));
    }

    #[test]
    fn standard_cron_jobs_are_recognized() {
        // The exact lines from a real Ubuntu 24.04 /etc/cron.d + /etc/crontab.
        assert!(is_standard_cron_job(
            "30 7-23 * * *   root [ -x /etc/init.d/anacron ] && if [ ! -d /run/systemd/system ]; then /usr/sbin/invoke-rc.d anacron start >/dev/null; fi"
        ));
        assert!(is_standard_cron_job(
            "10 3 * * * root test -e /run/systemd/system || SERVICE_MODE=1 /sbin/e2scrub_all -A -r"
        ));
        assert!(is_standard_cron_job(
            "09,39 *     * * *     root   [ -x /usr/lib/php/sessionclean ] && if [ ! -d /run/systemd/system ]; then /usr/lib/php/sessionclean; fi"
        ));
        assert!(is_standard_cron_job("5-55/10 * * * * root command -v debian-sa1 > /dev/null && debian-sa1 1 1"));
        assert!(is_standard_cron_job("17 *      * * *   root    cd / && run-parts --report /etc/cron.hourly"));
        // A custom job must NOT be suppressed.
        assert!(!is_standard_cron_job("0 2 * * * root /usr/local/bin/backup.sh"));
        assert!(!is_standard_cron_job("*/5 * * * * jayy /home/jayy/collect_metrics"));
    }

    #[test]
    fn cron_command_risk_covers_wildcards_and_relative_paths() {
        // Wildcard in the command arguments (the * in the time fields must
        // not trigger this — only the command part counts).
        let (sev, why) =
            cron_command_risk("0 2 * * * root tar czf /tmp/backup.tgz *").expect("wildcard");
        assert_eq!(sev, Severity::Medium);
        assert!(why.contains("wildcard"), "{why}");

        // Wildcards inside the time fields only — no command finding.
        assert!(cron_command_risk("*/5 * * * * root /usr/bin/sync").is_none());

        // Relative command path.
        let (sev, why) =
            cron_command_risk("0 2 * * * root backup.sh --all").expect("relative");
        assert_eq!(sev, Severity::Low);
        assert!(why.contains("relative"), "{why}");

        // Absolute path with shell builtins — clean.
        assert!(cron_command_risk("0 2 * * * root /usr/local/bin/backup.sh").is_none());
        assert!(cron_command_risk("17 * * * * root cd / && run-parts --report /etc/cron.hourly").is_none());
        assert!(cron_command_risk("0 2 * * * root test -x /usr/bin/job && /usr/bin/job").is_none());

        // Environment assignments and @reboot lines.
        assert!(cron_command_risk("SHELL=/bin/sh").is_none());
        let (sev, _) = cron_command_risk("@reboot root /opt/app/start *").expect("reboot");
        assert_eq!(sev, Severity::Medium);
        assert!(cron_command_risk("@reboot root /opt/app/start").is_none());
    }
}
