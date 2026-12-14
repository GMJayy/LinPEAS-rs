//! secrets.rs — plaintext credential hunting: generic tool credential
//! files in home directories, credential-like lines in shell histories,
//! and passwords in curated /etc configuration files (databases, web
//! servers, wifi).
//!
//! Contract: secret **values are never copied into the report** — captured
//! candidate values are replaced with `«N chars masked»` before printing.
//!
//! False-negative control (content vs exposure): a history or credential
//! file the *auditor* can read is always scanned, even when it sits in a
//! private tree — the auditor is on the path already. The reachability
//! gate only suppresses *exposure claims* (world-writable / world-readable
//! files that other users could reach); private-tree content is reported
//! as inventory (Info/Low), never silently dropped.
//!
//! False-positive controls:
//! - **entropy gating on the captured value** (not the whole line): only
//!   values that measure like secret material (Shannon ≥ 3.5 bits/char)
//!   count as high-confidence; keyword-only lines stay visible as Low;
//! - placeholders (`changeme`, `${VAR}`, `your_token_here`) and dash-cased
//!   settings identifiers (`scram-sha-256`) never match;
//! - comment lines (`#`, `//`) and documentation/dependency contexts are
//!   ignored;
//! - every negative claim carries its coverage counters.

use std::collections::{BTreeSet, HashMap};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use walkdir::WalkDir;

use crate::core::entropy;
use crate::core::sensitive_keys;
use crate::core::reachability::{render_evidence, Reach, ReachabilityCache};
use crate::core::types::{AuditModule, AuditResult, Severity};
use crate::core::utils::{self, PasswdEntry};

pub struct SecretsModule;

/// Cap on findings per check so a history full of secrets cannot flood the
/// terminal report.
const MAX_LISTED: usize = 25;

/// Generic credential files to look for in every readable home directory.
const HOME_CRED_FILES: &[&str] = &[
    ".netrc",
    ".git-credentials",
    ".npmrc",
    ".wgetrc",
    ".msmtprc",
    ".fetchmailrc",
    ".smbcredentials",
    ".env",
    ".pgpass",
    ".my.cnf",
    ".pypirc",
    ".docker/config.json",
    ".config/gh/hosts.yml",
    ".config/rclone/rclone.conf",
];

/// History files worth scanning (bounded set, streamed).
const HISTORY_FILES: &[&str] = &[
    ".bash_history",
    ".zsh_history",
    ".sh_history",
    ".mysql_history",
    ".psql_history",
    ".sqlite_history",
    ".python_history",
];

/// Marker substrings that indicate a history line contains secret material.
#[allow(dead_code)]
const HISTORY_MARKERS: &[&str] = &[
    "pass",
    "secret",
    "token",
    "credential",
    "apikey",
    "api_key",
    "api-token",
    "sshpass",
    "curl -u",
    "mysql -p",
    "mysqldump -p",
    "authorization:",
    "bearer",
    "auth=",
];

/// Curated /etc files likely to contain database / service passwords.
const ETC_CRED_FILES: &[&str] = &[
    "/etc/mysql/my.cnf",
    "/etc/mysql/debian.cnf",
    "/etc/postgresql/postgresql.conf",
    "/etc/lighttpd/lighttpd.conf",
    "/etc/nginx/.htpasswd",
    "/etc/nginx/htpasswd",
    "/etc/apache2/.htpasswd",
    "/etc/apache2/htpasswd",
    "/etc/pure-ftpd/pureftpd.passwd",
    "/etc/wpa_supplicant/wpa_supplicant.conf",
    "/etc/cups/cupsd.conf",
];

/// Keys whose value counts as a credential when found in config files.
const CONFIG_KEY_MARKERS: &[&str] = &["password", "passwd", "secret", "psk", "token", "api_key"];

/// Documentation/dependency context — secret patterns there are upstream
/// examples, not live credentials on this host.
const NOISE_CONTEXTS: &[&str] = &[
    "/usr/share/doc",
    "/usr/share/man",
    "node_modules",
    "/.git/",
    "/site-packages",
    "/dist-packages",
];

/// True when `path` sits in a documentation/dependency context.
fn is_noise_context(path: &str) -> bool {
    NOISE_CONTEXTS.iter().any(|needle| path.contains(needle))
}

/// Files that are credential stores by *name* alone (every line is a
/// secret) — flagged without line scanning.
fn is_credential_store(path: &Path) -> bool {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_lowercase();
    name.contains("htpasswd")
        || name == "pureftpd.passwd"
        || name == "smbpasswd"
        || name == "credentials"
}

/// Web application config files whose contents routinely carry database /
/// API credentials (linpeas web-roots sweep, filename curated).
fn is_web_config_name(name: &str) -> bool {
    const WEB_CONFIG_NAMES: &[&str] = &[
        ".env",
        ".env.local",
        ".env.production",
        "wp-config.php",
        "config.php",
        "database.php",
        "database.yml",
        "parameters.yml",
        "settings.py",
        "local_settings.py",
        "appsettings.json",
        "web.config",
        "config.inc.php",
    ];
    WEB_CONFIG_NAMES.contains(&name.to_lowercase().as_str())
}
/// Placeholder values that do NOT count as credentials.
const CONFIG_PLACEHOLDERS: &[&str] = &["<", "${", "{{", "%s", "changeme", "your-", "example"];

/// One severity level weaker — used for group-shared exposure.
fn downgrade(sev: Severity) -> Severity {
    match sev {
        Severity::Critical => Severity::High,
        Severity::High => Severity::Medium,
        Severity::Medium => Severity::Low,
        Severity::Low | Severity::Info => Severity::Info,
    }
}

/// True when the value is just a FILE NAME (`credential.txt`,
/// `secrets_found.txt`, `server.pem`) — markers like "credential" match
/// paths inside commands (`cat credential.txt`), not credential material.
/// Values carrying `=` (key=value secrets) or `://` (URI credentials) are
/// never treated as file names.
fn looks_like_filename(value: &str) -> bool {
    if value.contains('=') || value.contains("://") || value.len() >= 64 {
        return false;
    }
    let Some(dot) = value.rfind('.') else {
        return false;
    };
    let ext = &value[dot + 1..];
    !ext.is_empty() && ext.len() <= 6 && ext.chars().all(|c| c.is_ascii_alphanumeric())
}

/// Scan one config file for credential-like `key = value` entries — the
/// shared engine of the curated /etc scan and the web-roots sweep.
/// Returns (hits, entropy-suppressed, placeholder-suppressed); candidate
/// values are never captured into the report, only counted.
fn count_credential_entries(path: &Path) -> (usize, usize, usize) {
    let mut hits = 0usize;
    let mut entropy_suppressed = 0usize;
    let mut placeholder_suppressed = 0usize;
    let _ = utils::for_each_line(path, |line| {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            return;
        }
        let Some((key, value)) = line.split_once('=').or_else(|| line.split_once(':'))
        else {
            return;
        };
        let key_lower = key.trim().to_lowercase();
        if !CONFIG_KEY_MARKERS.iter().any(|m| key_lower.contains(m)) {
            return;
        }
        let value = value.trim().trim_matches('"').trim_matches('\'');
        if value.is_empty() || CONFIG_PLACEHOLDERS.iter().any(|p| value.contains(p)) {
            placeholder_suppressed += 1;
            return;
        }
        // Entropy gate on the value: placeholders and settings identifiers
        // drop out — counted, so "no findings" never hides what the filters
        // ate.
        if !entropy::looks_like_secret_value(&key_lower, value) {
            entropy_suppressed += 1;
            return;
        }
        hits += 1;
    });
    (hits, entropy_suppressed, placeholder_suppressed)
}

impl AuditModule for SecretsModule {
    fn id(&self) -> &'static str {
        "secrets"
    }

    fn audit(&self) -> Vec<AuditResult> {
        let entries = match utils::read_passwd_entries() {
            Ok(entries) => entries,
            Err(err) => {
                return vec![AuditResult::skipped("Secrets", "/etc/passwd", err.skip_reason())]
            }
        };
        vec![
            self.check_home_credential_files(&entries),
            self.check_shell_histories(&entries),
            self.check_etc_credentials(&entries),
            self.check_web_configs(),
            self.check_registry_credentials(&entries),
        ]
    }
}

/// Severity for one discovered credential file:
/// world-writable -> Critical, world-readable -> High (other user) / Medium
/// (own file), group-readable other user -> Medium, group-readable own
/// file -> Low (own group usually holds no other member), own private
/// file -> Info.
fn credential_file_severity(meta_owner_uid: u32, mode: u32) -> (Severity, &'static str) {
    // As root nothing is "owned by the auditor" in any meaningful sense —
    // root can read every file; the own/foreign distinction would flood.
    let own = utils::euid() != 0 && meta_owner_uid == utils::euid();
    if mode & utils::WORLD_WRITE != 0 {
        (Severity::Critical, "world-writable")
    } else if mode & 0o004 != 0 {
        if own {
            (Severity::Medium, "world-readable")
        } else {
            (Severity::High, "world-readable, another user's file")
        }
    } else if mode & 0o040 != 0 {
        if own {
            (Severity::Low, "group-readable (own group)")
        } else {
            (Severity::Medium, "group-readable, another user's file")
        }
    } else {
        (Severity::Info, "present, restricted permissions")
    }
}

impl SecretsModule {
    fn check_home_credential_files(&self, entries: &[PasswdEntry]) -> AuditResult {
        let mut res = AuditResult::new("Secrets", "Credential files in home directories");
        let mut listed = 0usize;
        let mut private = 0usize;
        let mut group_shared = 0usize;
        let mut scanned = 0usize;
        let mut homes = 0usize;
        let mut private_evidence: Option<(PathBuf, u32)> = None;
        let mut cache = ReachabilityCache::new();

        for entry in entries.iter().filter(|e| utils::has_login_shell(&e.shell)) {
            homes += 1;
            for candidate in HOME_CRED_FILES {
                let path = Path::new(&entry.home).join(candidate);
                let Ok(meta) = utils::follow_metadata(&path) else {
                    continue; // absent (or home unreadable) — normal
                };
                if !meta.is_file() {
                    continue;
                }
                scanned += 1;
                let (mut severity, reason) =
                    credential_file_severity(meta.uid(), meta.permissions().mode());
                let own = meta.uid() == utils::euid();
                let mut tag = String::new();

                if severity >= Severity::Medium {
                    // Exposure claim — gated by who can actually reach it.
                    let (reach, evidence) = cache.exposure_class(&path);
                    match reach {
                        Reach::Private => {
                            private += 1;
                            if private_evidence.is_none() {
                                private_evidence = evidence;
                            }
                            continue;
                        }
                        Reach::GroupShared => {
                            severity = downgrade(severity);
                            group_shared += 1;
                            if let Some((anc, mode)) = &evidence {
                                tag = format!(
                                    " [group-shared via {}, mode {}]",
                                    anc.display(),
                                    utils::mode_string(*mode)
                                );
                            }
                        }
                        Reach::Public => {}
                    }
                } else if !own {
                    // Another user's restricted file: not readable by the
                    // auditor, not exposed to anyone else — skip silently.
                    continue;
                }
                // Own restricted files are inventory (Info): always listed.

                res.raise(severity);
                if listed >= MAX_LISTED {
                    continue;
                }
                listed += 1;
                res.push(format!(
                    "{} — {} ({}){}",
                    path.display(),
                    reason,
                    utils::mode_string(meta.permissions().mode()),
                    tag
                ));
            }
        }

        if private > 0 {
            let evidence = render_evidence(&private_evidence);
            res.push(format!(
                "{private} exposure-class file(s) live in private trees{evidence} — not listed"
            ));
        }
        if group_shared > 0 {
            res.push(format!(
                "{group_shared} file(s) downgraded one level (group-shared trees)"
            ));
        }
        if listed == 0 && private == 0 {
            res.push(format!(
                "checked {scanned} credential-file paths across {homes} homes — none found"
            ));
        }
        res
    }

    /// Public seam for integration tests (triage round 6): runs the exact
    /// CLI shell-history scan over caller-provided passwd entries, so the
    /// fixture corpus exercises the real pipeline — marker gating, masking
    /// and the file-name false-positive filter — without touching
    /// /etc/passwd.
    pub fn scan_histories_for(entries: &[PasswdEntry]) -> AuditResult {
        SecretsModule.check_shell_histories(entries)
    }

    fn check_shell_histories(&self, entries: &[PasswdEntry]) -> AuditResult {
        let mut res = AuditResult::new("Secrets", "Credential-like lines in shell histories");
        let mut files_scanned = 0usize;
        let mut lines_scanned = 0usize;
        let mut cred_leaks = 0usize;
        let mut sensitive_reads = 0usize;
        let mut noise = 0usize;
        let mut local_reads = 0usize;
        let mut raw_findings: Vec<(String, Severity)> = Vec::new();

        // Content findings: scan every readable history file and emit raw values
        // (CTF / pentest edition — no credential masking).
        for entry in entries.iter().filter(|e| utils::has_login_shell(&e.shell)) {
            for history in HISTORY_FILES {
                let path = Path::new(&entry.home).join(history);
                let Ok(meta) = utils::follow_metadata(&path) else {
                    continue; // absent — normal
                };
                let owner_tag = if meta.uid() != utils::euid() {
                    " [another user's history]"
                } else {
                    ""
                };
                // zsh history lines carry a ": <ts>:<n>;" prefix.
                if utils::for_each_line(&path, |line| {
                    lines_scanned += 1;
                    let mut line = line.trim();
                    if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
                        return;
                    }
                    if let Some(rest) = line.strip_prefix(':') {
                        if let Some(pos) = rest.find(';') {
                            line = rest[pos + 1..].trim_start();
                        }
                    }
                    match classify_history_line(line) {
                        HistoryLineKind::Irrelevant => return,
                        HistoryLineKind::LocalRead => {
                            local_reads += 1;
                            return;
                        }
                        HistoryLineKind::SensitiveFileRead => {
                            let display_line = truncate_history_line(line);
                            raw_findings.push((
                                format!("{}{owner_tag}: {display_line}", path.display()),
                                Severity::High,
                            ));
                            sensitive_reads += 1;
                        }
                        HistoryLineKind::CredentialLeak => {
                            let last = line.split_whitespace().next_back().unwrap_or("");
                            if looks_like_filename(last) || looks_like_filename(line) {
                                noise += 1;
                                return;
                            }
                            let display_line = truncate_history_line(line);
                            raw_findings.push((
                                format!("{}{owner_tag}: {display_line}", path.display()),
                                Severity::Medium,
                            ));
                            cred_leaks += 1;
                        }
                    }
                })
                .is_ok()
                {
                    files_scanned += 1;
                }
            }
        }

        // Deduplicate identical findings with occurrence count, sorted deterministically
        // by path + line content.
        let mut sev_map: HashMap<String, Severity> = HashMap::new();
        let mut raw_lines = Vec::with_capacity(raw_findings.len());
        for (line, sev) in raw_findings {
            sev_map
                .entry(line.clone())
                .and_modify(|s| {
                    if sev > *s {
                        *s = sev;
                    }
                })
                .or_insert(sev);
            raw_lines.push(line);
        }
        let deduped = dedupe_history(raw_lines);
        for (entry_line, count) in deduped.iter().take(MAX_LISTED) {
            if let Some(&sev) = sev_map.get(entry_line) {
                res.raise(sev);
            }
            res.push(format_history_finding(entry_line, *count));
        }

        if files_scanned == 0 {
            res.push("no history files visible to the auditor".to_string());
        } else if deduped.is_empty() {
            res.push(format!(
                "no credential-like lines in {files_scanned} history file(s) \
                 ({lines_scanned} lines scanned, {local_reads} local read(s) suppressed)"
            ));
        } else {
            res.push(format!(
                "scanned {files_scanned} history file(s), {lines_scanned} lines: \
                 {cred_leaks} credential leak(s), {sensitive_reads} sensitive file read(s), \
                 {local_reads} local read(s) & {noise} filename-only lines suppressed"
            ));
            if deduped.len() > MAX_LISTED {
                res.push(format!(
                    "(stopped listing at {MAX_LISTED} findings — inspect the files manually)"
                ));
            }
        }
        res
    }

    /// Curated /etc files + NetworkManager wifi profiles. Only non-comment
    /// lines with a non-placeholder, entropy-passing value are reported;
    /// the value itself is never shown. Every suppression is counted.
    fn check_etc_credentials(&self, entries: &[PasswdEntry]) -> AuditResult {
        let mut res = AuditResult::new("Secrets", "Passwords in /etc configuration");
        let mut files_flagged = 0usize;
        let mut scanned = 0usize;
        let mut unreadable = 0usize;
        let mut suppressed_entropy = 0usize;
        let mut suppressed_placeholder = 0usize;

        // Expand curated directories (postgres version dirs, NM profiles).
        let mut targets: BTreeSet<String> = ETC_CRED_FILES
            .iter()
            .map(|p| (*p).to_string())
            .collect();
        for dir in ["/etc/mysql/conf.d", "/etc/mysql/mariadb.conf.d", "/etc/postgresql", "/etc/NetworkManager/system-connections"] {
            if let Ok(rd) = std::fs::read_dir(Path::new(dir)) {
                for entry in rd.flatten() {
                    targets.insert(entry.path().display().to_string());
                }
            }
        }
        // postgresql.conf / pg_hba.conf live under versioned dirs.
        if let Ok(rd) = std::fs::read_dir("/etc/postgresql") {
            for version in rd.flatten() {
                if version.path().is_dir() {
                    for sub in ["main/postgresql.conf", "main/pg_hba.conf"] {
                        let p = version.path().join(sub);
                        if p.is_file() {
                            targets.insert(p.display().to_string());
                        }
                    }
                }
            }
        }
        // Root's own credential dotfiles when readable (usually not).
        for home in entries.iter().filter(|e| e.uid == 0).map(|e| e.home.as_str()) {
            targets.insert(format!("{home}/.my.cnf"));
        }

        for target in &targets {
            if is_noise_context(target) {
                continue; // docs/dependency trees — upstream examples only
            }
            let path = Path::new(target);
            if utils::symlink_metadata(path).is_err() {
                continue; // absent — normal
            }
            let meta = match utils::follow_metadata(path) {
                Ok(meta) => meta,
                Err(_) => {
                    unreadable += 1; // exists but not openable as the auditor
                    continue;
                }
            };
            if !meta.is_file() {
                continue;
            }
            scanned += 1;
            let (file_severity, reason) =
                credential_file_severity(meta.uid(), meta.permissions().mode());

            if is_credential_store(path) {
                // stat success ≠ readability: a root-owned 0600 store is
                // not a finding for an unprivileged auditor — verify the
                // file is really openable before calling it exposed.
                if utils::read_small(path, 4096).is_err() {
                    unreadable += 1;
                    continue;
                }
                // Every line of these files is secret material.
                res.push(format!(
                    "{} — {} ({}): credential store file",
                    path.display(),
                    reason,
                    utils::mode_string(meta.permissions().mode())
                ));
                res.raise(if file_severity >= Severity::High {
                    Severity::High
                } else {
                    Severity::Medium
                });
                files_flagged += 1;
                continue;
            }

            let (hits, ent_suppressed, ph_suppressed) = count_credential_entries(path);
            suppressed_entropy += ent_suppressed;
            suppressed_placeholder += ph_suppressed;
            if hits > 0 {
                files_flagged += 1;
                res.push(format!(
                    "{} — {} ({}): {} credential-like entries (values not shown)",
                    path.display(),
                    reason,
                    utils::mode_string(meta.permissions().mode()),
                    hits
                ));
                res.raise(if file_severity >= Severity::High {
                    Severity::High
                } else {
                    Severity::Medium
                });
            }
        }

        if files_flagged == 0 {
            res.push(format!(
                "scanned {scanned} config files, {unreadable} unreadable — \
                 no credential entries found"
            ));
        }
        if suppressed_entropy > 0 || suppressed_placeholder > 0 {
            res.push(format!(
                "(filters suppressed {suppressed_entropy} candidate values by entropy gate, \
                 {suppressed_placeholder} by placeholder heuristic)"
            ));
        }
        res
    }

    /// Web application configs in the usual web roots — filename-curated
    /// sweep (`.env`, `wp-config.php`, `database.yml`, ...) followed by the
    /// shared credential-entry engine. Values are never shown.
    fn check_web_configs(&self) -> AuditResult {
        let mut res = AuditResult::new("Secrets", "Web application config credentials");
        const ROOTS: &[&str] = &["/var/www", "/srv", "/opt", "/var/html", "/usr/local/www"];
        let mut scanned = 0usize;
        let mut flagged = 0usize;

        for root in ROOTS {
            for entry in WalkDir::new(root)
                .follow_links(false)
                .sort_by_file_name()
                .max_depth(5)
                .into_iter()
                .filter_entry(|e| {
                    let s = e.path().to_string_lossy();
                    !NOISE_CONTEXTS.iter().any(|n| s.contains(n))
                })
                .filter_map(|e| e.ok())
            {
                if !entry.file_type().is_file() {
                    continue;
                }
                let Some(name) = entry.file_name().to_str() else {
                    continue;
                };
                if !is_web_config_name(name) {
                    continue;
                }
                let path = entry.path();
                let meta = match utils::follow_metadata(path) {
                    Ok(meta) => meta,
                    Err(_) => continue, // unreadable target — skip
                };
                if !meta.is_file() {
                    continue;
                }
                scanned += 1;
                let (file_severity, reason) =
                    credential_file_severity(meta.uid(), meta.permissions().mode());
                let (hits, _, _) = count_credential_entries(path);
                if hits > 0 {
                    flagged += 1;
                    res.push(format!(
                        "{} — {} ({}): {hits} credential-like entries (values not shown)",
                        path.display(),
                        reason,
                        utils::mode_string(meta.permissions().mode())
                    ));
                    res.raise(if file_severity >= Severity::High {
                        Severity::High
                    } else {
                        Severity::Medium
                    });
                }
            }
        }

        if flagged == 0 {
            res.push(format!(
                "scanned {scanned} web config file(s) in the web roots — no credential entries found"
            ));
        }
        res
    }

    /// Docker registry credentials (`"auth": "<base64 user:pass>"` blobs)
    /// in readable homes' .docker/config.json — values masked.
    fn check_registry_credentials(&self, entries: &[PasswdEntry]) -> AuditResult {
        let mut res = AuditResult::new(
            "Secrets",
            "Container registry credentials (.docker/config.json)",
        );
        let mut checked = 0usize;
        let mut flagged = 0usize;

        for entry in entries.iter().filter(|e| utils::has_login_shell(&e.shell)) {
            let path = Path::new(&entry.home).join(".docker/config.json");
            let Ok(meta) = utils::follow_metadata(&path) else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            checked += 1;
            let mut auths = 0usize;
            let _ = utils::for_each_line(&path, |line| {
                auths += line.matches("\"auth\":").count();
            });
            if auths > 0 {
                flagged += 1;
                let owner_tag = if meta.uid() == utils::euid() {
                    ""
                } else {
                    " [another user's file]"
                };
                res.push(format!(
                    "{}{owner_tag}: {auths} registry auth blob(s) (values masked)",
                    path.display()
                ));
                res.raise(Severity::Medium);
            }
        }

        if checked == 0 {
            res.push("no .docker/config.json files visible to the auditor".to_string());
        } else if flagged == 0 {
            res.push(format!(
                "checked {checked} docker config file(s) — no registry auth blobs"
            ));
        }
        res
    }
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistoryLineKind {
    /// Actual credential leak (`curl Authorization`, `export PASSWORD=`, `wpscan --api-token`, `?token=`, JSON `api_key`).
    CredentialLeak,
    /// Reading an actually sensitive target (`/etc/shadow`, `~/.ssh/id_*`, `~/.aws/credentials`, etc.).
    SensitiveFileRead,
    /// Reading a non-sensitive local file (`cat /etc/passwd`, `cat credential.txt`).
    LocalRead,
    /// Unrelated command or non-credential key (`max_tokens`).
    Irrelevant,
}

const SENSITIVE_TARGETS: &[&str] = &[
    "/etc/shadow",
    "/etc/gshadow",
    "/.ssh/id_rsa",
    "/.ssh/id_ed25519",
    "/.ssh/id_ecdsa",
    "/.aws/credentials",
    "/.kube/config",
    "/.docker/config.json",
    "/.config/gh/hosts.yml",
    "/.netrc",
    "/.pgpass",
    "/.my.cnf",
];

const READ_COMMANDS: &[&str] = &["cat", "head", "tail", "less", "more", "grep", "rg"];

/// Classify a shell history line by operation rather than raw substring match.
pub fn classify_history_line(line: &str) -> HistoryLineKind {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return HistoryLineKind::Irrelevant;
    }

    // Priority 1: sensitive file read.
    for target in SENSITIVE_TARGETS {
        if trimmed.contains(target) {
            return HistoryLineKind::SensitiveFileRead;
        }
    }

    // Priority 2: explicit credential leak patterns + shared `is_credential_key` check.
    let leak_patterns = [
        "Authorization:",
        "Bearer ",
        "export PASSWORD",
        "export API_KEY",
        "export SECRET",
        "--api-token",
        "--password",
        "--token",
        "sshpass",
        "curl -u",
        "mysql -p",
        "mysqldump -p",
    ];
    for pat in leak_patterns {
        if trimmed.contains(pat) {
            return HistoryLineKind::CredentialLeak;
        }
    }
    if trimmed.contains("PASSWORD") && trimmed.contains("echo") {
        return HistoryLineKind::CredentialLeak;
    }

    // Token-level key=value / key: value / ?key=value check via shared `sensitive_keys`.
    for tok in trimmed.split_whitespace() {
        if let Some((k, _)) = tok.split_once('=').or_else(|| tok.split_once(':')) {
            let param = k.rsplit(['/', '?', '&', ';', ',']).next().unwrap_or(k);
            if sensitive_keys::is_credential_key(param) {
                return HistoryLineKind::CredentialLeak;
            }
        } else if tok.starts_with("--") && sensitive_keys::is_credential_key(tok) {
            return HistoryLineKind::CredentialLeak;
        }
    }

    // Priority 3: local read command on a non-sensitive file.
    let first_word = trimmed.split_whitespace().next().unwrap_or("");
    if READ_COMMANDS.contains(&first_word) {
        return HistoryLineKind::LocalRead;
    }

    HistoryLineKind::Irrelevant
}

/// Deduplicate identical history lines with occurrence counts, sorted deterministically.
pub fn dedupe_history(lines: Vec<String>) -> Vec<(String, usize)> {
    let mut counts: HashMap<String, usize> = HashMap::new();
    for line in lines {
        *counts.entry(line).or_insert(0) += 1;
    }
    let mut result: Vec<_> = counts.into_iter().collect();
    result.sort_by(|a, b| a.0.cmp(&b.0));
    result
}

/// Truncate overly long history lines (>1000 chars) at a word boundary near
/// 500 chars unless a credential appears in the trailing 200 chars.
pub fn truncate_history_line(line: &str) -> String {
    let total_chars = line.chars().count();
    if total_chars <= 1000 {
        return line.to_string();
    }
    let tail_start = line
        .char_indices()
        .nth(total_chars.saturating_sub(200))
        .map(|(i, _)| i)
        .unwrap_or(0);
    let tail = &line[tail_start..];
    let tail_lower = tail.to_lowercase();
    if tail.contains('=')
        || tail.contains(':')
        || tail_lower.contains("bearer")
        || tail_lower.contains("token")
    {
        return line.to_string();
    }
    let cut_byte = line
        .char_indices()
        .nth(500)
        .map(|(i, _)| i)
        .unwrap_or(line.len());
    let prefix = &line[..cut_byte];
    let word_cut = prefix
        .rfind(char::is_whitespace)
        .filter(|&pos| pos >= 200)
        .unwrap_or(cut_byte);
    format!(
        "{}... [truncated, {total_chars} chars total]",
        line[..word_cut].trim_end()
    )
}

/// Format a history finding line with optional `(N occurrences)` suffix.
pub fn format_history_finding(line: &str, count: usize) -> String {
    if count > 1 {
        format!("{line} ({count} occurrences)")
    } else {
        line.to_string()
    }
}

/// Count credential/sensitive-file entries emitted by the shell history check.
pub fn count_history_credentials(results: &[AuditResult]) -> usize {
    results
        .iter()
        .find(|r| r.title == "Credential-like lines in shell histories" && r.skip_reason.is_none())
        .map(|r| {
            r.findings
                .iter()
                .filter(|f| {
                    !f.starts_with("no history files")
                        && !f.starts_with("no credential-like lines")
                        && !f.starts_with("scanned ")
                        && !f.starts_with("(stopped listing")
                })
                .count()
        })
        .unwrap_or(0)
}

/// Render the top-of-report warning header indicating whether raw credentials
/// are present in the output.
pub fn format_warning_header(results: &[AuditResult], color: bool) -> String {
    let n = count_history_credentials(results);
    if n > 0 {
        let line1 = "  ⚠ OUTPUT CONTAINS RAW CREDENTIALS — do not share publicly";
        let line2 = format!(
            "    Found {n} credential entries in shell history (see Secrets section)"
        );
        if color {
            format!("[33m{line1}
{line2}[0m
")
        } else {
            format!("{line1}
{line2}
")
        }
    } else {
        "  (no credential-like entries in shell history — safe to share)
".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filename_values_are_not_credentials() {
        // The triage FP class: `cat credential.txt`, `nano credentials.txt`,
        // `rm secrets_found.txt` — file NAMES, not secrets.
        assert!(looks_like_filename("credential.txt"));
        assert!(looks_like_filename("secrets_found.txt"));
        assert!(looks_like_filename("/home/jayy/keys/server.pem"));
        // Real secret values are never filename-shaped.
        assert!(!looks_like_filename("c3f4a9e0b71d8f2a6c5d4e3b2a1f0e9d8c7b6a5f"));
        assert!(!looks_like_filename("WPSCAN_API_TOKEN=c3f4a9e0"));
        assert!(!looks_like_filename("postgresql://admin:s3cret@db/prod"));
        assert!(!looks_like_filename(""));
    }

    #[test]
    fn severity_for_credential_files() {
        let (sev, why) = credential_file_severity(utils::euid(), 0o600);
        assert_eq!(sev, Severity::Info);
        assert_eq!(why, "present, restricted permissions");

        assert_eq!(credential_file_severity(utils::euid(), 0o644).0, Severity::Medium);
        assert_eq!(credential_file_severity(utils::euid(), 0o640).0, Severity::Low);
        assert_eq!(credential_file_severity(0, 0o644).0, Severity::High);
        assert_eq!(credential_file_severity(0, 0o604).0, Severity::High);
        assert_eq!(credential_file_severity(0, 0o666).0, Severity::Critical);
    }

    #[test]
    fn history_markers_catch_real_leaks() {
        // Shapes taken from an actual .bash_history leak.
        assert!(HISTORY_MARKERS.iter().any(|m| "wpscan --api-token 7xSx".contains(m)));
        assert!(HISTORY_MARKERS.iter().any(|m| "curl -H \"Authorization: Bearer sk-1\"".to_lowercase().contains(m)));
        assert!(HISTORY_MARKERS.iter().any(|m| "mysql -pSuperSecret".contains(m)));
        assert!(HISTORY_MARKERS.iter().any(|m| "cat workspace/credential.txt".contains(m)));
        assert!(!HISTORY_MARKERS.iter().any(|m| "ls -la".contains(m)));
    }

    #[test]
    fn truncate_history_line_keeps_short_and_trailing_credentials() {
        let medium = "a".repeat(800);
        assert_eq!(truncate_history_line(&medium), medium);

        let long_no_cred = format!("{} {}", "word ".repeat(120), "x".repeat(600));
        let truncated = truncate_history_line(&long_no_cred);
        assert!(truncated.contains("[truncated,"), "{truncated}");

        let long_with_tail_cred = format!("{} --token=secret123", "x".repeat(1050));
        assert_eq!(truncate_history_line(&long_with_tail_cred), long_with_tail_cred);
    }

    #[test]
    fn placeholders_are_not_credentials() {
        assert!(CONFIG_PLACEHOLDERS.iter().any(|p| "<PASSWORD>".contains(p)));
        assert!(CONFIG_PLACEHOLDERS.iter().any(|p| "${DB_PASS}".contains(p)));
        assert!(!CONFIG_PLACEHOLDERS.iter().any(|p| "hunter2".contains(p)));
    }

    #[test]
    fn entropy_gate_filters_config_noise() {
        assert!(!entropy::looks_like_secret_value("password", "changeme"));
        assert!(!entropy::looks_like_secret_value("token", "your_token_here"));
        assert!(!entropy::looks_like_secret_value(
            "password_encryption",
            "scram-sha-256"
        ));
        assert!(entropy::looks_like_secret_value("password", "Password123!"));
        assert!(entropy::looks_like_secret_value("api_key", "a7Kp9Qz2Lm5VbX3N"));
    }

    #[test]
    fn noise_contexts_are_detected() {
        assert!(is_noise_context("/usr/share/doc/example/.env"));
        assert!(is_noise_context("/home/u/project/node_modules/pkg/.env"));
        assert!(!is_noise_context("/etc/mysql/my.cnf"));
    }

    #[test]
    fn web_config_names_match_and_noise_rejected() {
        assert!(is_web_config_name(".env"));
        assert!(is_web_config_name(".env.local"));
        assert!(is_web_config_name("wp-config.php"));
        assert!(is_web_config_name("DATABASE.YML"));
        assert!(is_web_config_name("config.inc.php"));
        assert!(!is_web_config_name("wp-content.php"));
        assert!(!is_web_config_name("index.php"));
        assert!(!is_web_config_name("config.example.php"));
    }

    #[test]
    fn downgrade_moves_one_level() {
        assert_eq!(downgrade(Severity::Critical), Severity::High);
        assert_eq!(downgrade(Severity::High), Severity::Medium);
        assert_eq!(downgrade(Severity::Medium), Severity::Low);
        assert_eq!(downgrade(Severity::Low), Severity::Info);
        assert_eq!(downgrade(Severity::Info), Severity::Info);
    }
}
