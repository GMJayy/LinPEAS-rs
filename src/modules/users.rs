//! users.rs — account & credential auditing.
//!
//! Checks: UID-0 accounts, /etc/shadow exposure + passwordless accounts,
//! sudoers world-writable / NOPASSWD entries, passwordless `sudo -l`
//! enrichment (the one allowed fork: privileged external state, always run
//! non-interactively), doas configuration and SSH key/authorized_keys
//! permissions.
//!
//! Credential file contents are NEVER copied verbatim into findings — only
//! structural facts (field emptiness, modes, ownership). `sudo -l` output is
//! configuration, not secret material, and is shown.

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::core::gtfobins;
use crate::core::reachability::ReachabilityCache;
use crate::core::types::{AuditError, AuditModule, AuditResult, Severity, SkipReason};
use crate::core::utils::{self, PasswdEntry};

pub struct UsersModule;

/// Private SSH key file names worth checking (stat only, never read).
const SSH_KEYS: &[&str] = &["id_rsa", "id_ed25519", "id_ecdsa", "identity"];

/// Read + parse /etc/passwd once; shared by several checks.
fn read_passwd() -> Result<Vec<PasswdEntry>, AuditError> {
    utils::read_passwd_entries()
}

/// Parse a `sudo -l` grant line such as
/// `(ALL : ALL) NOPASSWD: /usr/bin/vim` or `(root) ALL`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SudoGrant {
    nopasswd: bool,
    /// True when the `(runas)` field permits running as root (`root` or `ALL`).
    runas_root: bool,
    /// The command spec after `(host)` — `ALL`, one path or a comma list.
    pub spec: String,
}

/// Sudo tags that may prefix a command spec, in any order/combination.
const SUDO_TAGS: &[&str] = &[
    "NOPASSWD:",
    "PASSWD:",
    "SETENV:",
    "NOSETENV:",
    "EXEC:",
    "NOEXEC:",
    "INTERCEPT:",
    "NOINTERCEPT:",
    "LOG_INPUT:",
    "NOLOG_INPUT:",
    "LOG_OUTPUT:",
    "NOLOG_OUTPUT:",
    "MAIL:",
    "NOMAIL:",
    "FOLLOW:",
    "NOFOLLOW:",
];

pub fn parse_sudo_grant_line(line: &str) -> Option<SudoGrant> {
    let open = line.find('(')?;
    let close = line[open..].find(')')? + open;
    let runas = line[open + 1..close].trim();
    let runas_user = runas.split(':').next().unwrap_or(runas).trim();
    let runas_root = runas_user.is_empty()
        || runas_user.eq_ignore_ascii_case("root")
        || runas_user.eq_ignore_ascii_case("all")
        || runas_user.split(',').any(|u| {
            let u = u.trim();
            u.eq_ignore_ascii_case("root") || u.eq_ignore_ascii_case("all")
        });
    let after = line[close + 1..].trim();
    if after.is_empty() {
        return None;
    }
    // Strip tags in a loop — sudo may emit any combination/order
    // (`SETENV: NOPASSWD: /usr/bin/python3`, `NOPASSWD: SETENV: …`).
    let mut nopasswd = false;
    let mut rest = after;
    loop {
        let upper_rest = rest.to_uppercase();
        let mut stripped = false;
        for tag in SUDO_TAGS {
            if upper_rest.starts_with(tag) {
                if *tag == "NOPASSWD:" {
                    nopasswd = true;
                }
                rest = rest[tag.len()..].trim_start();
                stripped = true;
                break;
            }
        }
        if !stripped {
            break;
        }
    }
    if rest.is_empty() {
        return None;
    }
    // Also detect NOPASSWD: placed on a later comma-separated command.
    if !nopasswd && rest.to_uppercase().contains("NOPASSWD:") {
        nopasswd = true;
    }
    Some(SudoGrant {
        nopasswd,
        runas_root,
        spec: rest.to_string(),
    })
}

/// Account name from an /etc/shadow line whose password field is *empty*
/// (`alice::19500:…`) — a real passwordless login. Locked accounts (`!`,
/// `*`) and hash-bearing lines return `None`.
pub fn shadow_passwordless(line: &str) -> Option<&str> {
    let mut fields = line.split(':');
    let name = fields.next()?;
    let hash = fields.next()?;
    if name.is_empty() || !hash.is_empty() {
        return None;
    }
    Some(name)
}

/// `Some(count)` of accounts with an empty password field when
/// /etc/shadow is readable by the auditor (root or readable shadow group),
/// `None` when unreadable — the caller must degrade gracefully.
fn empty_password_accounts() -> Option<usize> {
    let mut count = 0usize;
    utils::for_each_line(Path::new("/etc/shadow"), |line| {
        if shadow_passwordless(line).is_some() {
            count += 1;
        }
    })
    .ok()
    .map(|()| count)
}

/// Per-file SDDM autologin state parsed from one config file.
#[derive(Debug, PartialEq, Eq, Clone)]
pub enum SddmAutologin {
    /// No `[Autologin]` section in this file.
    NoSection,
    /// `[Autologin]` present but `User=` missing or empty.
    SectionWithoutUser,
    /// `[Autologin]` with a non-empty `User=<name>`.
    Enabled(String),
}

/// Parse one SDDM config file: inside an `[Autologin]` section, a
/// non-comment `User=` line (spaces around `=` tolerated) enables
/// unattended login. A `User=` outside the section does not count.
pub fn parse_autologin(content: &str) -> SddmAutologin {
    let mut in_autologin = false;
    let mut section_seen = false;
    for line in content.lines() {
        let line = line.trim();
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_autologin = line[1..line.len() - 1].eq_ignore_ascii_case("Autologin");
            section_seen |= in_autologin;
            continue;
        }
        if in_autologin {
            let lower = line.to_lowercase();
            if lower.starts_with("relautologin=false") {
                // Explicit disable flag does not itself enable autologin.
                continue;
            }
            if let Some((key, value)) = line.split_once('=') {
                if key.trim().eq_ignore_ascii_case("user") && !value.trim().is_empty() {
                    return SddmAutologin::Enabled(value.trim().to_string());
                }
            }
        }
    }
    if section_seen {
        SddmAutologin::SectionWithoutUser
    } else {
        SddmAutologin::NoSection
    }
}

/// Combine per-file (name, read-result) pairs: any `Enabled` wins (the most
/// specific state), then `SectionWithoutUser`, else `NoSection`. Returns
/// (status, source file of the decision, readable count, unreadable count)
/// so the report carries verifiable evidence and the UNVERIFIED marker.
pub fn combine_sddm_status<E>(
    files: &[(String, Result<String, E>)],
) -> (SddmAutologin, Option<String>, usize, usize) {
    let readable = files.iter().filter(|(_, r)| r.is_ok()).count();
    let unreadable = files.len() - readable;
    let mut status = SddmAutologin::NoSection;
    let mut source = None;
    for (name, result) in files {
        let Ok(content) = result else { continue };
        match parse_autologin(content) {
            SddmAutologin::Enabled(user) => {
                return (SddmAutologin::Enabled(user), Some(name.clone()), readable, unreadable);
            }
            SddmAutologin::SectionWithoutUser => {
                if status == SddmAutologin::NoSection {
                    status = SddmAutologin::SectionWithoutUser;
                    source = Some(name.clone());
                }
            }
            SddmAutologin::NoSection => {}
        }
    }
    (status, source, readable, unreadable)
}

/// Config files SDDM actually reads: /etc/sddm.conf plus EVERY regular
/// file in /etc/sddm.conf.d (drop-ins carry no required extension).
fn sddm_config_files() -> Vec<PathBuf> {
    // /etc/sddm.conf only counts when it exists — on a host without any
    // SDDM config the check must SKIP, not report "0 scanned, 1 unreadable"
    // (triage round 5 field finding).
    let mut files = Vec::new();
    let main = Path::new("/etc/sddm.conf");
    if main.is_file() {
        files.push(main.to_path_buf());
    }
    if let Ok(entries) = fs::read_dir(Path::new("/etc/sddm.conf.d")) {
        let mut dropins: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_file())
            .collect();
        dropins.sort();
        files.extend(dropins);
    }
    files
}

/// Read every SDDM config file and combine into one status.
fn sddm_status() -> SddmAutologin {
    let files: Vec<_> = sddm_config_files()
        .into_iter()
        .map(|path| (path.display().to_string(), utils::read_small(&path, 64 * 1024)))
        .collect();
    combine_sddm_status(&files).0
}

/// True when any SDDM config file enables autologin — the PAM check's
/// cross-reference.
fn sddm_autologin_enabled() -> bool {
    matches!(sddm_status(), SddmAutologin::Enabled(_))
}

/// Basename of a command spec like `/usr/bin/vim` or `vim` (without flags
/// or the trailing comma of a grant list).
pub fn grant_binary(spec: &str) -> &str {
    spec.split_whitespace()
        .next()
        .map(|cmd| cmd.trim_end_matches(','))
        .and_then(|cmd| Path::new(cmd).file_name())
        .and_then(|n| n.to_str())
        .unwrap_or("")
}

/// Every command in a grant spec — `(ALL) NOPASSWD: /usr/bin/ls, /usr/bin/vim`
/// yields both binaries; tags are already stripped by the parser.
pub fn grant_binaries(spec: &str) -> Vec<&str> {
    spec.split(',')
        .filter_map(|cmd| {
            let mut cmd = cmd.trim();
            // Strip any per-command sudo tags (`NOPASSWD:`, `SETENV:`, ...).
            loop {
                let upper = cmd.to_uppercase();
                let mut stripped = false;
                for tag in SUDO_TAGS {
                    if upper.starts_with(tag) {
                        cmd = cmd[tag.len()..].trim_start();
                        stripped = true;
                        break;
                    }
                }
                if !stripped {
                    break;
                }
            }
            if cmd.is_empty() || cmd.starts_with('!') {
                return None;
            }
            let first = cmd.split_whitespace().next().unwrap_or(cmd);
            // `ALL` is a meta-spec, not a binary path.
            if first.eq_ignore_ascii_case("ALL") {
                return None;
            }
            let base = grant_binary(first);
            if base.is_empty() {
                None
            } else {
                Some(base)
            }
        })
        .collect()
}

/// Classify one sudoers line (main file or sudoers.d fragment). Returns the
/// severity bump plus the reason — the first matching rule wins.
///
/// Rules (linpeas parity, ordered by interest):
/// - `env_keep` granting `LD_PRELOAD` / `LD_LIBRARY_PATH` / `LD_AUDIT`:
///   the classic shared-library injection through sudo;
/// - `NOPASSWD` / `!authenticate`: passwordless privileged entries;
/// - a wildcard `*` in the command spec: argument-injection class
///   (`/usr/bin/zip *` style grants).
pub fn sudoers_line_finding(line: &str) -> Option<(Severity, &'static str)> {
    let upper = line.to_uppercase();
    if upper.contains("ENV_KEEP")
        && (upper.contains("LD_PRELOAD")
            || upper.contains("LD_LIBRARY_PATH")
            || upper.contains("LD_AUDIT"))
    {
        return Some((
            Severity::High,
            "env_keep preserves LD_* — shared-library injection through sudo",
        ));
    }
    if line.contains("NOPASSWD") || line.contains("!authenticate") {
        return Some((Severity::High, "passwordless privileged entry"));
    }
    // Wildcard in the command spec: text after the runas part / NOPASSWD:.
    let spec = match (line.find("NOPASSWD:"), line.find(')')) {
        (Some(pos), _) => &line[pos + "NOPASSWD:".len()..],
        (None, Some(pos)) if pos + 1 < line.len() => &line[pos + 1..],
        _ => return None,
    };
    if spec
        .split_whitespace()
        .any(|tok| tok.contains('*') && !tok.contains('='))
    {
        return Some((
            Severity::Medium,
            "wildcard in command spec — argument injection potential",
        ));
    }
    None
}

impl AuditModule for UsersModule {
    fn id(&self) -> &'static str {
        "users"
    }

    fn audit(&self) -> Vec<AuditResult> {
        match read_passwd() {
            Err(err) => vec![AuditResult::skipped("Users", "/etc/passwd", err.skip_reason())],
            Ok(entries) => vec![
                self.check_uid0(&entries),
                self.check_shadow(),
                self.check_sudoers(),
                self.check_sudo_l(),
                self.check_sudo_groups(),
                self.check_doas(),
                self.check_pam(),
                self.check_sddm_autologin(),
                self.check_nsswitch(),
                self.check_enterprise_identity(),
                self.check_ssh_keys(&entries),
                self.check_authorized_keys(&entries),
            ],
        }
    }
}

impl UsersModule {
    /// Any account with UID 0 other than `root` is a red flag.
    fn check_uid0(&self, entries: &[PasswdEntry]) -> AuditResult {
        let mut res = AuditResult::new("Users", "UID-0 accounts (superusers)");
        for entry in entries.iter().filter(|entry| entry.uid == 0) {
            if entry.name == "root" {
                res.push(format!("root — shell {}", entry.shell));
            } else {
                res.push(format!(
                    "{} — uid 0 with non-root name, shell {}",
                    entry.name, entry.shell
                ));
                res.raise(Severity::High);
            }
        }
        res
    }

    /// /etc/shadow permission exposure + empty (passwordless) hash fields.
    /// Stat'd following symlinks; a non-regular /etc/shadow (symlink setup)
    /// is reported as unusual instead of misjudging lstat modes.
    fn check_shadow(&self) -> AuditResult {
        const SHADOW: &str = "/etc/shadow";
        let mut res = AuditResult::new("Users", "/etc/shadow exposure & passwordless accounts");

        let meta = match utils::follow_metadata(Path::new(SHADOW)) {
            Ok(meta) => meta,
            Err(err) => {
                res.skip_reason = Some(err.skip_reason());
                return res;
            }
        };

        if !meta.is_file() {
            res.push(format!(
                "{SHADOW} is not a regular file — unusual layout, inspect manually"
            ));
            res.raise(Severity::Low);
            return res;
        }

        if utils::is_world_readable(&meta) {
            res.push(format!(
                "{SHADOW} is world-readable ({}) — password hashes exposed",
                utils::mode_string(meta.permissions().mode())
            ));
            res.raise(Severity::Critical);
        }
        if utils::is_world_writable(&meta) {
            res.push(format!(
                "{SHADOW} is world-writable ({}) — password hashes replaceable",
                utils::mode_string(meta.permissions().mode())
            ));
            res.raise(Severity::Critical);
        }

        match utils::for_each_line(Path::new(SHADOW), |line| {
            if let Some(name) = shadow_passwordless(line) {
                res.push(format!("account '{name}' has an empty password field"));
                res.raise(Severity::High);
            }
            // Hash material is never copied into the report.
        }) {
            Ok(()) => {
                if res.findings.is_empty() {
                    res.push("readable and every account has a password field set".to_string());
                }
            }
            Err(err) => {
                if matches!(err, AuditError::PermissionDenied { .. }) {
                    // Expected — and good — for an unprivileged auditor.
                    res.push("unreadable by current user (good)".to_string());
                } else if res.findings.is_empty() {
                    res.skip_reason = Some(err.skip_reason());
                } else {
                    res.push(format!("(partial scan: {err})"));
                }
            }
        }
        res
    }

    /// sudoers: world-writable files, missing sudo setup (doas-only hosts),
    /// NOPASSWD / !authenticate entries in the main file and fragments.
    fn check_sudoers(&self) -> AuditResult {
        let mut res = AuditResult::new("Users", "sudoers configuration");
        let main = Path::new("/etc/sudoers");

        let euid = utils::euid();
        let groups = utils::process_groups();
        match utils::follow_metadata(main) {
            Ok(meta) => {
                let mode = meta.permissions().mode();
                if utils::is_world_writable(&meta)
                    || utils::auditor_owner_writable(mode, meta.uid(), euid)
                    || utils::auditor_group_writable(mode, meta.gid(), &groups, euid)
                {
                    res.push(format!(
                        "/etc/sudoers is writable by the auditor ({}) — can grant root",
                        utils::mode_string(mode)
                    ));
                    res.raise(Severity::Critical);
                }
            }
            Err(AuditError::NotFound { .. }) => {
                if !Path::new("/etc/sudoers.d").exists() {
                    res.skip_reason = Some(SkipReason::UnsupportedPlatform {
                        detail: "no /etc/sudoers and no /etc/sudoers.d (doas-only or sudo-less system?)"
                            .to_string(),
                    });
                    return res;
                }
                res.push("/etc/sudoers missing but /etc/sudoers.d exists".to_string());
                res.raise(Severity::Low);
            }
            Err(err) => {
                res.skip_reason = Some(err.skip_reason());
                return res;
            }
        }

        // /etc/sudoers is mode 0440 — unreadable as unprivileged user is the
        // expected case; fragments under /etc/sudoers.d are often readable.
        match utils::for_each_line(main, |line| {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                return;
            }
            if let Some((severity, reason)) = sudoers_line_finding(line) {
                res.push(format!("privileged entry ({reason}): {line}"));
                res.raise(severity);
            }
        }) {
            Ok(()) => {}
            Err(err) => {
                if res.findings.is_empty() {
                    // Expected: 0440 root file, unreadable content — the
                    // sudoers.d fragments below still get parsed.
                    res.push(format!("main file not readable by the auditor ({err})"));
                }
            }
        }

        match fs::read_dir(Path::new("/etc/sudoers.d")) {
            Ok(entries) => {
                let mut files: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
                files.sort();
                for file in &files {
                    if let Ok(meta) = utils::follow_metadata(file) {
                        let mode = meta.permissions().mode();
                        if utils::is_world_writable(&meta)
                            || utils::auditor_owner_writable(mode, meta.uid(), euid)
                            || utils::auditor_group_writable(mode, meta.gid(), &groups, euid)
                        {
                            res.push(format!(
                                "{} is writable by the auditor ({})",
                                file.display(),
                                utils::mode_string(mode)
                            ));
                            res.raise(Severity::Critical);
                        }
                    }
                    let _ = utils::for_each_line(file, |line| {
                        let line = line.trim();
                        if line.is_empty() || line.starts_with('#') {
                            return;
                        }
                        if let Some((severity, reason)) = sudoers_line_finding(line) {
                            res.push(format!("{} ({reason}): {line}", file.display()));
                            res.raise(severity);
                        }
                    });
                }
            }
            Err(_) => {} // sudoers.d absent or unreadable — not a finding by itself
        }

        res
    }

    /// Passwordless `sudo -l` — the one allowed fork (privileged external
    /// state), always non-interactive: `sudo -n -l` never prompts, so the
    /// audit can never hang on a password question.
    fn check_sudo_l(&self) -> AuditResult {
        let mut res = AuditResult::new("Users", "Passwordless sudo grants (sudo -n -l)");

        let output = match Command::new("sudo")
            .args(["-n", "-l"])
            .stdin(Stdio::null())
            .output()
        {
            Ok(output) => output,
            Err(_) => {
                res.skip_reason = Some(SkipReason::NotApplicable {
                    detail: "sudo binary not found".to_string(),
                });
                return res;
            }
        };

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if stderr.contains("a password is required") || stderr.contains("incorrect password") {
                res.push("sudo requires a password — passwordless escalation not available (good)".to_string());
            } else {
                res.skip_reason = Some(SkipReason::NotApplicable {
                    detail: format!("sudo -n -l failed: {}", stderr.lines().next().unwrap_or("")),
                });
            }
            return res;
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        let mut grants = 0usize;
        for line in stdout.lines() {
            let line = line.trim_end();
            if !line.contains('(') || line.starts_with("User ") || line.starts_with("Matching") || line.starts_with("Commands") || line.starts_with("Runas") {
                continue;
            }
            let line = line.trim();
            let Some(grant) = parse_sudo_grant_line(line) else {
                continue;
            };
            grants += 1;
            let grant_bins = grant_binaries(&grant.spec);
            let gtfo_sudo = grant_bins.iter().find_map(|b| {
                gtfobins::find_function(b, gtfobins::GtfobinContext::Sudo)
                    .zip(gtfobins::find(b))
            });
            let bin = grant_bins
                .iter()
                .find_map(|b| gtfobins::gtfo_hint(b));
            let wildcard = grant
                .spec
                .split_whitespace()
                .any(|tok| tok.contains('*') && !tok.contains('='));
            let is_all = grant
                .spec
                .split(',')
                .any(|cmd| cmd.trim() == "ALL");

            if is_all && grant.nopasswd && grant.runas_root {
                res.push(format!("passwordless ALL: {line} — full root"));
                res.raise(Severity::Critical);
            } else if is_all && grant.nopasswd {
                res.push(format!("passwordless ALL (non-root runas): {line}"));
                res.raise(Severity::High);
            } else if is_all {
                res.push(format!(
                    "ALL grant, password required (cached-timestamp window): {line}"
                ));
                res.raise(Severity::Medium);
            } else if grant.nopasswd {
                if let Some((func, entry)) = gtfo_sudo {
                    res.push(format!(
                        "passwordless GTFOBins grant: {line}\n    → technique: {}\n    → reference: {}",
                        func.code.replace('\n', "\n      "),
                        entry.reference
                    ));
                    res.raise(Severity::Critical);
                } else {
                    match bin {
                        Some(hint) => {
                            res.push(format!("passwordless GTFOBins grant: {line} — {hint}"));
                            res.raise(Severity::Critical);
                        }
                        None => {
                            res.push(format!("passwordless grant: {line}"));
                            res.raise(Severity::High);
                        }
                    }
                }
            } else if gtfo_sudo.is_some() || bin.is_some() {
                res.push(format!(
                    "grant with cached-timestamp bypass potential: {line}"
                ));
                res.raise(Severity::Medium);
            } else if wildcard {
                res.push(format!(
                    "grant with wildcard in command spec — argument injection potential: {line}"
                ));
                res.raise(Severity::Medium);
            } else {
                res.push(format!("grant: {line}"));
                res.raise(Severity::Low);
            }
        }

        if grants == 0 {
            res.push("no passwordless sudo grants for the current user".to_string());
        }
        res
    }

    /// doas: world-writable configs or `permit nopass` rules — the main
    /// file plus fragments in /etc/doas.d.
    fn check_doas(&self) -> AuditResult {
        let mut res = AuditResult::new("Users", "doas configuration (/etc/doas.conf)");

        let mut configs: Vec<PathBuf> = vec![PathBuf::from("/etc/doas.conf")];
        if let Ok(entries) = fs::read_dir("/etc/doas.d") {
            let mut fragments: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
            fragments.sort();
            configs.extend(fragments);
        }
        configs.retain(|path| utils::symlink_metadata(path).is_ok());

        if configs.is_empty() {
            res.skip_reason = Some(SkipReason::UnsupportedPlatform {
                detail: "no doas configuration (sudo-based system?)".to_string(),
            });
            return res;
        }

        for path in &configs {
            if let Ok(meta) = utils::follow_metadata(path) {
                if utils::is_world_writable(&meta) {
                    res.push(format!(
                        "{} is world-writable ({})",
                        path.display(),
                        utils::mode_string(meta.permissions().mode())
                    ));
                    res.raise(Severity::Critical);
                }
            }

            let _ = utils::for_each_line(path, |line| {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    return;
                }
                if line.starts_with("permit")
                    && (line.contains("nopass") || line.contains("persist"))
                {
                    res.push(format!("{}: doas permit: {line}", path.display()));
                    res.raise(Severity::High);
                }
            });
        }
        if res.findings.is_empty() {
            res.push("no passwordless doas permits".to_string());
        }
        res
    }

    /// sudo/wheel/admin group roster — who can escalate (inventory for the
    /// auditor; membership of the *auditor* is called out explicitly).
    fn check_sudo_groups(&self) -> AuditResult {
        let mut res = AuditResult::new("Users", "Privilege groups (sudo/wheel/admin)");
        let mut found = 0usize;
        let auditor = utils::passwd_name_db()
            .get(&utils::euid())
            .cloned()
            .unwrap_or_default();

        for name in ["sudo", "wheel", "admin"] {
            let Some(gid) = gid_of_group(name) else {
                continue;
            };
            let members = utils::group_db().get(&gid).cloned().unwrap_or_default();
            found += 1;
            if members.is_empty() {
                res.push(format!("group '{name}' (gid {gid}): no members"));
            } else {
                res.push(format!(
                    "group '{name}' (gid {gid}): {}",
                    members.join(", ")
                ));
                if members.iter().any(|m| m == &auditor) {
                    res.push(format!(
                        "the auditor is a member of '{name}' — password sudo may be available"
                    ));
                    res.raise(Severity::Low);
                }
            }
        }

        if found == 0 {
            res.push("no sudo/wheel/admin groups defined".to_string());
        }
        res
    }

    /// PAM stack anomalies: `nullok` (empty passwords accepted at login),
    /// `pam_permit` (always-success) and out-of-place `pam_exec` hooks.
    fn check_pam(&self) -> AuditResult {
        let mut res = AuditResult::new("Users", "PAM configuration anomalies (/etc/pam.d)");
        let dir = Path::new("/etc/pam.d");
        if !dir.is_dir() {
            res.skip_reason = Some(SkipReason::NotApplicable {
                detail: "no /etc/pam.d (non-PAM system?)".to_string(),
            });
            return res;
        }

        let mut files = 0usize;
        let mut hits = 0usize;
        // Standard scaffolding (pam_permit in a stack that also carries
        // pam_deny) is counted and summarized on ONE line — triage round 5.
        let mut scaffold_files: Vec<(String, usize)> = Vec::new();
        let mut scaffold_total = 0usize;
        if let Ok(entries) = fs::read_dir(dir) {
            let mut pam_paths: Vec<PathBuf> = entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.is_file())
                .collect();
            pam_paths.sort();
            for path in pam_paths {
                files += 1;
                // Debian scaffolding: common-auth chains pam_unix -> pam_deny
                // -> pam_permit, so a pam_permit line in a file that also
                // carries an active (uncommented) pam_deny is the stock pattern.
                // A commented `# pam_deny.so` must never suppress a backdoor.
                let mut has_pam_deny = false;
                let _ = utils::for_each_line(&path, |line| {
                    let trimmed = line.trim();
                    if !trimmed.is_empty()
                        && !trimmed.starts_with('#')
                        && trimmed.contains("pam_deny.so")
                    {
                        has_pam_deny = true;
                    }
                });
                let mut scaffold_here = 0usize;
                let _ = utils::for_each_line(&path, |line| {
                    let line = line.trim();
                    if line.is_empty() || line.starts_with('#') {
                        return;
                    }
                    let lower = line.to_lowercase();
                    if lower.contains("pam_permit.so") {
                        if has_pam_deny {
                            // Stock Debian pattern — counted, summarized
                            // once after the loop, never printed per line.
                            scaffold_here += 1;
                        } else if path.file_name().and_then(|n| n.to_str()) == Some("sddm-autologin") {
                            // Upstream SDDM ships this stack as-is (autologin
                            // is by definition passwordless). Only matters
                            // when [Autologin] is actually configured.
                            if sddm_autologin_enabled() {
                                res.push(format!(
                                    "{}: sddm autologin ENABLED (pam_permit stack) — physical access yields an unattended session: {line}",
                                    path.display()
                                ));
                                res.raise(Severity::Low);
                            } else {
                                res.push(format!(
                                    "{}: pam_permit without pam_deny — see the 'SDDM autologin configuration' check (upstream default stack): {line}",
                                    path.display()
                                ));
                            }
                            hits += 1;
                        } else {
                            res.push(format!(
                                "{}: pam_permit WITHOUT pam_deny — always-success module: {line}",
                                path.display()
                            ));
                            res.raise(Severity::High);
                            hits += 1;
                        }
                    } else if lower.contains("pam_exec.so") {
                        res.push(format!(
                            "{}: pam_exec hook (inspect the binary): {line}",
                            path.display()
                        ));
                        res.raise(Severity::Low);
                        hits += 1;
                    } else if lower.contains("nullok") {
                        // nullok alone is the distro default — it is only
                        // exploitable when an account actually has an empty
                        // password field. Cross-check /etc/shadow when the
                        // auditor can read it.
                        match empty_password_accounts() {
                            Some(0) => {
                                res.push(format!(
                                    "{}: nullok present but no readable account has an empty password field (distro default, not exploitable): {line}",
                                    path.display()
                                ));
                                hits += 1;
                            }
                            Some(count) => {
                                res.push(format!(
                                    "{}: nullok AND {count} account(s) with an empty password field — empty-password login possible: {line}",
                                    path.display()
                                ));
                                res.raise(Severity::High);
                                hits += 1;
                            }
                            None => {
                                res.push(format!(
                                    "{}: nullok (empty-password accounts unverifiable: /etc/shadow not readable — check `awk -F: '($2==\"\"){{print $1}}' /etc/shadow`): {line}",
                                    path.display()
                                ));
                                res.raise(Severity::Low);
                                hits += 1;
                            }
                        }
                    }
                });
                if scaffold_here > 0 {
                    scaffold_total += scaffold_here;
                    let name = path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("?")
                        .to_string();
                    scaffold_files.push((name, scaffold_here));
                }
            }
        }

        // One line for all standard scaffolding instead of one per
        // occurrence (triage round 5: the anomaly list printed identical
        // pam_permit evidence ten times).
        if scaffold_total > 0 {
            res.push(format!(
                "{scaffold_total} standard pam_permit entries across {} (pam_deny present in each stack) — not listed",
                Self::summarize_scaffold_files(&scaffold_files)
            ));
        }
        if hits == 0 && scaffold_total == 0 {
            res.push(format!(
                "{files} PAM files scanned — no nullok/pam_permit/pam_exec anomalies"
            ));
        }
        res
    }

    /// Compact `file×count` list for the scaffolding summary — capped at
    /// five entries so the summary stays one line.
    fn summarize_scaffold_files(files: &[(String, usize)]) -> String {
        let mut parts: Vec<String> = Vec::new();
        for (name, count) in files.iter().take(5) {
            parts.push(if *count > 1 {
                format!("{name}×{count}")
            } else {
                name.clone()
            });
        }
        if files.len() > 5 {
            parts.push(format!("+{} more files", files.len() - 5));
        }
        parts.join(", ")
    }
    /// SDDM autologin: dedicated 4-state check (triage round 5). The
    /// scanner previously folded this into a PAM line and reported
    /// "autologin not configured" even when a drop-in configured it —
    /// without distinguishing an unreadable file from an absent section.
    fn check_sddm_autologin(&self) -> AuditResult {
        let mut res = AuditResult::new("Users", "SDDM autologin configuration");
        let paths = sddm_config_files();
        if paths.is_empty() {
            res.skip_reason = Some(SkipReason::NotApplicable {
                detail: "no SDDM configuration found (sddm not installed?)".to_string(),
            });
            return res;
        }
        let files: Vec<_> = paths
            .iter()
            .map(|path| (path.display().to_string(), utils::read_small(path, 64 * 1024)))
            .collect();
        let (status, source, readable, unreadable) = combine_sddm_status(&files);
        match status {
            SddmAutologin::Enabled(user) => {
                res.push(format!(
                    "autologin enabled for user={user} (pam_permit in sddm-autologin matches configured autologin)"
                ));
                if let Some(src) = &source {
                    res.push(format!("  evidence: {src} contains [Autologin] with a non-empty User="));
                }
                res.raise(Severity::Low);
            }
            SddmAutologin::SectionWithoutUser => {
                res.push("autologin section present but User not set".to_string());
                if let Some(src) = &source {
                    res.push(format!("  evidence: {src} contains [Autologin] without User="));
                }
            }
            SddmAutologin::NoSection => {
                res.push(format!(
                    "no autologin configured — {readable} config file(s) scanned"
                ));
            }
        }
        if unreadable > 0 {
            res.push(format!(
                "UNVERIFIED: {readable} config files readable, {unreadable} unreadable"
            ));
        }
        res
    }

    /// NSS resolution sources: `passwd`/`group` lines that consult LDAP/NIS
    /// widen the authentication attack surface.
    fn check_nsswitch(&self) -> AuditResult {
        let mut res = AuditResult::new("Users", "NSS sources (/etc/nsswitch.conf)");
        match utils::for_each_line(Path::new("/etc/nsswitch.conf"), |line| {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                return;
            }
            let lower = line.to_lowercase();
            if (lower.starts_with("passwd") || lower.starts_with("group"))
                && (lower.contains("ldap") || lower.contains("nis"))
            {
                res.push(format!("centralized identity source configured: {line}"));
                res.raise(Severity::Low);
            }
        }) {
            Ok(()) => {
                if res.findings.is_empty() {
                    res.push("local files only — no LDAP/NIS identity sources".to_string());
                }
            }
            Err(err) => {
                res.skip_reason = Some(err.skip_reason());
            }
        }
        res
    }

    /// Enterprise identity & directory configuration posture (SSSD / Kerberos).
    /// Stat-only for secret files (`/etc/krb5.keytab`, `/etc/sssd/sssd.conf`) —
    /// contents are never read.
    fn check_enterprise_identity(&self) -> AuditResult {
        let mut res = AuditResult::new(
            "Users",
            "Enterprise identity & directory configs (SSSD / Kerberos)",
        );
        let euid = utils::euid();
        let groups = utils::process_groups();
        let mut present = 0usize;

        for (label, path_str) in [
            ("Kerberos keytab", "/etc/krb5.keytab"),
            ("SSSD configuration", "/etc/sssd/sssd.conf"),
        ] {
            let path = Path::new(path_str);
            let Ok(meta) = utils::follow_metadata(path) else {
                continue;
            };
            present += 1;
            let mode = meta.permissions().mode();
            let writable = utils::is_world_writable(&meta)
                || utils::auditor_owner_writable(mode, meta.uid(), euid)
                || utils::auditor_group_writable(mode, meta.gid(), &groups, euid);
            let readable = utils::is_world_readable(&meta)
                || (euid != 0 && mode & 0o040 != 0 && groups.contains(&meta.gid()));
            if writable {
                res.push(format!(
                    "{path_str} ({label}) is writable by the auditor ({}) — identity config/keytab can be modified",
                    utils::mode_string(mode)
                ));
                res.raise(Severity::Critical);
            } else if readable {
                res.push(format!(
                    "{path_str} ({label}) is readable by the auditor ({}) — tighten permissions to 0600 root:root",
                    utils::mode_string(mode)
                ));
                res.raise(Severity::High);
            } else {
                res.push(format!(
                    "{path_str} ({label}) present, restricted ({})",
                    utils::mode_string(mode)
                ));
            }
        }

        let krb5_conf = Path::new("/etc/krb5.conf");
        if let Ok(meta) = utils::follow_metadata(krb5_conf) {
            present += 1;
            let mode = meta.permissions().mode();
            let writable = utils::is_world_writable(&meta)
                || utils::auditor_owner_writable(mode, meta.uid(), euid)
                || utils::auditor_group_writable(mode, meta.gid(), &groups, euid);
            if writable {
                res.push(format!(
                    "/etc/krb5.conf is writable by the auditor ({}) — Kerberos realm/KDC config can be altered",
                    utils::mode_string(mode)
                ));
                res.raise(Severity::High);
            } else {
                res.push(format!(
                    "/etc/krb5.conf present ({})",
                    utils::mode_string(mode)
                ));
            }
        }

        if present == 0 {
            res.skip_reason = Some(SkipReason::NotApplicable {
                detail: "no SSSD or Kerberos configuration found".to_string(),
            });
        }
        res
    }

    /// SSH private keys with group/other permissions (stat only — key
    /// material is never read into the report). Over-permissioned keys
    /// inside private directory trees are invisible to other users and only
    /// counted.
    fn check_ssh_keys(&self, entries: &[PasswdEntry]) -> AuditResult {
        let mut res = AuditResult::new("Users", "SSH private key permissions");
        let mut cache = ReachabilityCache::new();
        let mut private = 0usize;
        let mut checked = 0usize;

        let candidates = entries.iter().filter(|entry| {
            (entry.home.starts_with("/home/") || entry.home == "/root")
                && utils::has_login_shell(&entry.shell)
        });

        for entry in candidates {
            for key in SSH_KEYS {
                let path = Path::new(&entry.home).join(".ssh").join(key);
                match utils::follow_metadata(&path) {
                    Ok(meta) => {
                        checked += 1;
                        if !meta.is_file() || meta.permissions().mode() & 0o077 == 0 {
                            continue;
                        }
                        if !cache.is_reachable_by_others(&path) {
                            private += 1;
                            continue;
                        }
                        res.push(format!(
                            "{} (owner uid {}, mode {}) readable/writable by group or others",
                            path.display(),
                            meta.uid(),
                            utils::mode_string(meta.permissions().mode())
                        ));
                        res.raise(Severity::Medium);
                    }
                    Err(_) => {} // absent or unreadable — normal as unprivileged user
                }
            }
        }

        if private > 0 {
            res.push(format!(
                "{private} over-permissioned key(s) live in private directories \
                 (not reachable by other users) — not flagged"
            ));
        }
        if res.findings.is_empty() {
            res.push(format!(
                "checked {checked} private-key paths — none over-permissioned"
            ));
        }
        res
    }

    /// authorized_keys: who can log in where, and whether the file can be
    /// tampered with. Tampering requires *reachability* — a world-writable
    /// file under a private tree is not a backdoor vector.
    fn check_authorized_keys(&self, entries: &[PasswdEntry]) -> AuditResult {
        let mut res = AuditResult::new("Users", "authorized_keys audit");
        let mut counted = 0usize;
        let mut candidates = 0usize;
        let mut exist = 0usize;
        let mut readable = 0usize;
        let mut denied = 0usize;
        let mut candidate_names: Vec<String> = Vec::new();
        let mut cache = ReachabilityCache::new();

        for entry in entries.iter().filter(|e| utils::has_login_shell(&e.shell)) {
            // Triage round 6 (P2-C): the candidate population is counted
            // FIRST — "checked 0 path(s)" was ambiguous between "no file
            // exists anywhere" and "no home was ever looked at".
            candidates += 1;
            candidate_names.push(entry.name.clone());
            let path = Path::new(&entry.home).join(".ssh/authorized_keys");
            let meta = match utils::follow_metadata(&path) {
                Ok(meta) => meta,
                Err(_) => continue, // absent — normal
            };
            if !meta.is_file() {
                continue;
            }
            exist += 1;
            let reachable = cache.is_reachable_by_others(&path);
            if utils::is_world_writable(&meta) && reachable {
                res.push(format!(
                    "{} is world-writable ({}) — anyone can add a backdoor key",
                    path.display(),
                    utils::mode_string(meta.permissions().mode())
                ));
                res.raise(Severity::Critical);
                continue;
            }
            if reachable
                && meta.uid() != utils::euid()
                && meta.permissions().mode() & 0o004 != 0
            {
                res.push(format!(
                    "another user's {} is world-readable ({})",
                    path.display(),
                    utils::mode_string(meta.permissions().mode())
                ));
                res.raise(Severity::High);
            }
            let mut keys = 0usize;
            if utils::for_each_line(&path, |line| {
                let line = line.trim();
                if !line.is_empty() && !line.starts_with('#') {
                    keys += 1;
                }
            })
            .is_ok()
            {
                readable += 1;
                if keys > 0 {
                    counted += keys;
                    res.push(format!("{}: {keys} key(s)", path.display()));
                }
            } else {
                // Existence is verifiable, contents are not — state both.
                denied += 1;
                res.push(format!(
                    "{}: present but not readable (permission denied — contents unverified)",
                    path.display()
                ));
            }
        }

        // Coverage summary is ALWAYS the closing line: candidates, exist
        // and readable are three different claims (triage round 6, P2-C).
        let mut shown = candidate_names.clone();
        let extra = shown.len().saturating_sub(6);
        shown.truncate(6);
        let more = if extra > 0 {
            format!(", +{extra} more")
        } else {
            String::new()
        };
        res.push(format!(
            "{candidates} candidate paths checked ({names}{more}), {exist} exist, {readable} readable{}, {counted} key(s) found",
            if denied > 0 {
                format!(" ({denied} permission denied)")
            } else {
                String::new()
            },
            names = shown.join(", "),
        ));
        res
    }
}

/// Resolve a group name to its gid via /etc/group.
fn gid_of_group(name: &str) -> Option<u32> {
    let mut gid = None;
    let _ = utils::for_each_line(Path::new("/etc/group"), |line| {
        let mut fields = line.trim().split(':');
        if fields.next() == Some(name) {
            gid = fields.nth(1).and_then(|g| g.parse().ok());
        }
    });
    gid
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::utils::parse_passwd_line;

    #[test]
    fn parses_sddm_autologin_config() {
        // Enabled: [Autologin] with a non-empty User=.
        assert_eq!(
            parse_autologin("[General]\nNumlock=on\n\n[Autologin]\nUser=jayy\nSession=plasma\n"),
            SddmAutologin::Enabled("jayy".to_string())
        );
        // Commented or empty User= leaves the section user-less.
        assert_eq!(
            parse_autologin("[Autologin]\n#User=jayy\nUser=\n"),
            SddmAutologin::SectionWithoutUser
        );
        // User= outside an [Autologin] section does not count.
        assert_eq!(
            parse_autologin("[Users]\nUser=admin\n\n[Autologin]\nSession=plasma\n"),
            SddmAutologin::SectionWithoutUser
        );
        // No [Autologin] section at all.
        assert_eq!(
            parse_autologin("[General]\nNumlock=on\n"),
            SddmAutologin::NoSection
        );
        // Section matching is case-insensitive; spaces around `=` tolerated.
        assert_eq!(
            parse_autologin("[autologin]\nUser = jayy\n"),
            SddmAutologin::Enabled("jayy".to_string())
        );
    }

    /// Triage round 5 corpus — the 4-state SDDM report, combined over the
    /// real file set (/etc/sddm.conf + /etc/sddm.conf.d/*).
    #[test]
    fn sddm_status_corpus() {
        let ok = |content: &str| Ok::<_, ()>(content.to_string());

        // Empty sddm.conf + a theme-only drop-in → "no autologin configured".
        let (status, _, readable, unreadable) = combine_sddm_status(&[
            ("/etc/sddm.conf".to_string(), ok("")),
            (
                "/etc/sddm.conf.d/other.conf".to_string(),
                ok("[Theme]\nCurrent=breeze\n"),
            ),
        ]);
        assert_eq!(status, SddmAutologin::NoSection);
        assert_eq!((readable, unreadable), (2, 0));

        // kde_settings.conf with User=jayy → enabled for jayy, evidence
        // points at the drop-in.
        let (status, source, _, _) = combine_sddm_status(&[
            ("/etc/sddm.conf".to_string(), ok("")),
            (
                "/etc/sddm.conf.d/kde_settings.conf".to_string(),
                ok("[Autologin]\nUser=jayy\nSession=plasma\n"),
            ),
        ]);
        assert_eq!(status, SddmAutologin::Enabled("jayy".to_string()));
        assert_eq!(
            source.as_deref(),
            Some("/etc/sddm.conf.d/kde_settings.conf")
        );

        // [Autologin] present but User missing/empty → section-only state.
        let (status, _, _, _) = combine_sddm_status(&[
            ("/etc/sddm.conf".to_string(), ok("[Autologin]\nSession=plasma\n")),
        ]);
        assert_eq!(status, SddmAutologin::SectionWithoutUser);

        // Unreadable file → UNVERIFIED counts are surfaced.
        let (status, _, readable, unreadable) = combine_sddm_status(&[
            ("/etc/sddm.conf".to_string(), ok("")),
            ("/etc/sddm.conf.d/secret.conf".to_string(), Err::<String, ()>(())),
        ]);
        assert_eq!(status, SddmAutologin::NoSection);
        assert_eq!((readable, unreadable), (1, 1));

        // Enabled wins even when another file is unreadable — but the
        // report still carries the UNVERIFIED marker.
        let (status, _, readable, unreadable) = combine_sddm_status(&[
            ("/etc/sddm.conf".to_string(), Err::<String, ()>(())),
            (
                "/etc/sddm.conf.d/kde_settings.conf".to_string(),
                ok("[Autologin]\nUser=jayy\n"),
            ),
        ]);
        assert!(matches!(status, SddmAutologin::Enabled(_)));
        assert_eq!((readable, unreadable), (1, 1));
    }

    /// PAM scaffolding summary stays one compact line (triage round 5).
    #[test]
    fn pam_scaffolding_summary_is_compact() {
        let files = vec![
            ("common-auth".to_string(), 2),
            ("common-session".to_string(), 2),
            ("common-session-noninteractive".to_string(), 2),
            ("common-password".to_string(), 1),
            ("common-account".to_string(), 1),
            ("sddm-greeter".to_string(), 1),
        ];
        let line = UsersModule::summarize_scaffold_files(&files);
        assert_eq!(
            line,
            "common-auth×2, common-session×2, common-session-noninteractive×2, common-password, common-account, +1 more files"
        );
        assert_eq!(line.matches('\n').count(), 0);
        let single = UsersModule::summarize_scaffold_files(&[("common-auth".to_string(), 3)]);
        assert_eq!(single, "common-auth×3");
    }

    /// Triage round 6 (P2-C): candidates / exist / readable are three
    /// different claims; a present-but-unreadable file is stated as such
    /// with the path as evidence.
    #[test]
    fn authorized_keys_three_state_coverage() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        // Candidate without ~/.ssh at all.
        let ghost = tmp.path().join("ghost");
        std::fs::create_dir_all(&ghost).unwrap();
        // Candidate with a readable authorized_keys holding one key.
        let reader = tmp.path().join("reader");
        std::fs::create_dir_all(reader.join(".ssh")).unwrap();
        std::fs::write(reader.join(".ssh/authorized_keys"), b"ssh-ed25519 AAAA test\n").unwrap();
        // Candidate with an unreadable authorized_keys.
        let locked = tmp.path().join("locked");
        std::fs::create_dir_all(locked.join(".ssh")).unwrap();
        let ak = locked.join(".ssh/authorized_keys");
        std::fs::write(&ak, b"ssh-ed25519 AAAA x\n").unwrap();
        let mut perms = std::fs::metadata(&ak).unwrap().permissions();
        perms.set_mode(0o000);
        std::fs::set_permissions(&ak, perms).unwrap();

        let entry = |name: &str, home: &std::path::Path| utils::PasswdEntry {
            name: name.to_string(),
            uid: utils::euid(),
            gid: 0,
            home: home.display().to_string(),
            shell: "/bin/bash".to_string(),
        };
        let entries = vec![
            entry("ghost", &ghost),
            entry("reader", &reader),
            entry("locked", &locked),
        ];
        let module = UsersModule;
        let res = module.check_authorized_keys(&entries);
        let summary = res.findings.last().unwrap();
        assert!(
            summary.contains("3 candidate paths checked (ghost, reader, locked)"),
            "{summary}"
        );
        assert!(
            summary.contains("2 exist, 1 readable (1 permission denied)"),
            "{summary}"
        );
        assert!(
            res.findings
                .iter()
                .any(|f| f.contains("locked") && f.contains("present but not readable")),
            "{res:?}"
        );
        // restore so tempdir drop can remove it
        let mut perms = std::fs::metadata(&ak).unwrap().permissions();
        perms.set_mode(0o600);
        std::fs::set_permissions(&ak, perms).unwrap();
    }

    #[test]
    fn detects_empty_password_field_in_shadow() {
        // Passwordless account: the second field is EMPTY — splitn(2, ':')
        // returned ":19500:…" and never detected it (pre-fix bug).
        assert_eq!(
            shadow_passwordless("alice::19500:0:99999:7:::"),
            Some("alice")
        );
        assert_eq!(shadow_passwordless("bob::"), Some("bob"));
        // Locked / hash-bearing accounts are not passwordless.
        assert_eq!(shadow_passwordless("carol:!:19500:0:99999:7:::"), None);
        assert_eq!(
            shadow_passwordless("root:$6$hash$junk:19500:0:99999:7:::"),
            None
        );
        assert_eq!(shadow_passwordless(""), None);
    }

    #[test]
    fn sudo_tags_strip_in_any_order() {
        // Combined tag order that broke the pre-fix parser.
        let g = parse_sudo_grant_line("(ALL) SETENV: NOPASSWD: /usr/bin/python3").unwrap();
        assert!(g.nopasswd);
        assert_eq!(g.spec, "/usr/bin/python3");

        let g = parse_sudo_grant_line("(ALL) NOPASSWD: SETENV: /usr/bin/python3").unwrap();
        assert!(g.nopasswd);
        assert_eq!(g.spec, "/usr/bin/python3");

        let g = parse_sudo_grant_line("(root) /usr/bin/systemctl restart sshd").unwrap();
        assert!(!g.nopasswd);
        assert_eq!(g.spec, "/usr/bin/systemctl restart sshd");

        let g = parse_sudo_grant_line("(ALL : ALL) NOPASSWD: ALL").unwrap();
        assert!(g.nopasswd);
        assert_eq!(g.spec, "ALL");
    }

    #[test]
    fn grant_binaries_cover_every_command() {
        // Pre-fix: only the first command of a comma list was examined.
        let g = parse_sudo_grant_line("(ALL) NOPASSWD: /usr/bin/ls, /usr/bin/vim").unwrap();
        assert_eq!(grant_binaries(&g.spec), vec!["ls", "vim"]);
        assert_eq!(grant_binaries("ALL"), Vec::<&str>::new());
        assert_eq!(grant_binaries("/usr/bin/less"), vec!["less"]);
    }

    #[test]
    fn parses_passwd_fixture_lines() {
        let entry = parse_passwd_line("root:x:0:0:root:/root:/bin/bash").expect("valid line");
        assert_eq!(entry.uid, 0);
        assert_eq!(entry.home, "/root");
        assert!(parse_passwd_line("# comment").is_none());
        assert!(parse_passwd_line("").is_none());
        assert!(parse_passwd_line("svc:x:not-a-number:0::/:").is_none());
    }

    #[test]
    fn parses_synthetic_passwd_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("passwd");
        std::fs::write(
            &path,
            "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n",
        )
        .unwrap();

        let mut parsed = Vec::new();
        utils::for_each_line(&path, |line| {
            if let Some(entry) = parse_passwd_line(line) {
                parsed.push(entry);
            }
        })
        .unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[1].shell, "/usr/sbin/nologin");
    }

    #[test]
    fn parses_sudo_grant_lines() {
        // Actual `sudo -n -l` output shapes.
        let g = parse_sudo_grant_line("(ALL : ALL) ALL").expect("all");
        assert!(g.nopasswd == false && g.spec == "ALL");

        let g = parse_sudo_grant_line("(root) NOPASSWD: /usr/bin/vim").expect("nopass vim");
        assert!(g.nopasswd);
        assert_eq!(g.spec, "/usr/bin/vim");
        assert_eq!(grant_binary(&g.spec), "vim");
        assert!(gtfobins::gtfo_hint(grant_binary(&g.spec)).is_some());

        let g = parse_sudo_grant_line("(root) NOPASSWD: /usr/sbin/reboot, /usr/bin/systemctl").expect("list");
        assert_eq!(grant_binary(&g.spec), "reboot");
        assert!(gtfobins::gtfo_hint(grant_binary(&g.spec)).is_none());

        assert!(parse_sudo_grant_line("User jayy may run the following commands on host:").is_none());
    }

    #[test]
    fn sudoers_rules_catch_env_keep_wildcards_and_nopasswd() {
        let (sev, why) = sudoers_line_finding(
            "Defaults env_keep += \"LD_PRELOAD LD_LIBRARY_PATH\"",
        )
        .expect("env_keep");
        assert_eq!(sev, Severity::High);
        assert!(why.contains("LD_*"));

        let (sev, why) = sudoers_line_finding(
            "jayy ALL=(ALL) NOPASSWD: /usr/bin/tar *",
        )
        .expect("nopass wildcard");
        // NOPASSWD wins over the wildcard (first rule wins) but the wildcard
        // path is exercised through the sudo -l grant parser instead.
        assert_eq!(sev, Severity::High);
        assert!(why.contains("passwordless"));

        let (sev, why) =
            sudoers_line_finding("jayy ALL=(root) /usr/bin/zip *").expect("wildcard");
        assert_eq!(sev, Severity::Medium);
        assert!(why.contains("wildcard"));

        let (sev, _) = sudoers_line_finding("%admin ALL=(ALL) NOPASSWD: ALL").expect("nopass");
        assert_eq!(sev, Severity::High);

        // Env assignments, Cmnd_Alias definitions and comments stay quiet.
        assert!(sudoers_line_finding("Defaults env_keep += \"COLORS DISPLAY\"").is_none());
        assert!(sudoers_line_finding("Cmnd_Alias POWER = /sbin/shutdown, /sbin/reboot").is_none());
        assert!(sudoers_line_finding("#Defaults:root env_reset").is_none());
        assert!(sudoers_line_finding("").is_none());
    }

    #[test]
    fn sudo_group_resolution_works_or_absent() {
        // root group always exists with gid 0; sudo/wheel may not.
        assert_eq!(gid_of_group("root"), Some(0));
        let sudo = gid_of_group("sudo");
        if let Some(gid) = sudo {
            assert_ne!(gid, 0);
        }
    }
}
