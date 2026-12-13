//! system.rs — host information: distro family (via /etc/os-release),
//! kernel, ASLR, kernel-pointer exposure, PATH hygiene and credential-like
//! environment variables (values are always masked).
//!
//! Container detection lives in `containers.rs`; hardening sysctls in
//! `defenses.rs`.

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use crate::core::cve;
use crate::core::types::{AuditModule, AuditResult, Severity, SkipReason};
use crate::core::utils;

pub struct SystemModule;

/// Distro family — the branching axis required by the audit contract
/// (package managers, log locations, sudo/doas, spool paths differ).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DistroFamily {
    Debian,
    Rhel,
    Alpine,
    Arch,
    Unknown,
}

impl std::fmt::Display for DistroFamily {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DistroFamily::Debian => f.write_str("debian-like (apt/dpkg)"),
            DistroFamily::Rhel => f.write_str("rhel-like (yum/dnf/rpm)"),
            DistroFamily::Alpine => f.write_str("alpine (apk)"),
            DistroFamily::Arch => f.write_str("arch-like (pacman)"),
            DistroFamily::Unknown => f.write_str("unknown"),
        }
    }
}

/// Map an /etc/os-release `ID` onto its family.
pub fn distro_family(id: &str) -> DistroFamily {
    match id {
        "debian" | "ubuntu" | "kali" | "linuxmint" | "raspbian" | "pop" | "pureos" | "devuan" => {
            DistroFamily::Debian
        }
        "rhel" | "centos" | "fedora" | "rocky" | "almalinux" | "ol" | "amzn" | "sles"
        | "opensuse-leap" | "opensuse-tumbleweed" | "anolis" => DistroFamily::Rhel,
        "alpine" => DistroFamily::Alpine,
        "arch" | "manjaro" | "endeavouros" | "artix" => DistroFamily::Arch,
        _ => DistroFamily::Unknown,
    }
}

/// Parse `KEY=VALUE` lines (quotes stripped) of /etc/os-release.
pub fn parse_os_release(content: &str) -> BTreeMap<String, String> {
    let mut vars = BTreeMap::new();
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            let value = value
                .trim()
                .trim_matches('"')
                .trim_matches('\'')
                .to_string();
            vars.insert(key.trim().to_string(), value);
        }
    }
    vars
}

impl AuditModule for SystemModule {
    fn id(&self) -> &'static str {
        "system"
    }

    fn audit(&self) -> Vec<AuditResult> {
        vec![
            self.check_os_release(),
            self.check_kernel(),
            self.check_sudo_version_cves(),
            self.check_aslr(),
            self.check_kptr_restrict(),
            self.check_path_env(),
            self.check_env_secrets(),
        ]
    }
}

impl SystemModule {
    fn check_os_release(&self) -> AuditResult {
        let mut res = AuditResult::new("System", "Operating system (/etc/os-release)");
        match utils::read_small(Path::new("/etc/os-release"), 16 * 1024) {
            Ok(content) => {
                let vars = parse_os_release(&content);
                let id = vars.get("ID").map(String::as_str).unwrap_or("unknown");
                let pretty = vars
                    .get("PRETTY_NAME")
                    .cloned()
                    .unwrap_or_else(|| format!("(no PRETTY_NAME, ID={id})"));
                res.push(format!("{pretty} — family: {}", distro_family(id)));
                res.push(format!("ID={id}"));
                if let Some(version) = vars.get("VERSION_ID") {
                    res.push(format!("VERSION_ID={version}"));
                }
            }
            Err(err) => {
                res.skip_reason = Some(err.skip_reason());
            }
        }
        res
    }

    fn check_kernel(&self) -> AuditResult {
        let mut res = AuditResult::new("System", "Kernel version (/proc/sys/kernel/osrelease)");
        match utils::read_small(Path::new("/proc/sys/kernel/osrelease"), 256) {
            Ok(version) => {
                let version = version.trim();
                res.push(format!("kernel {version}"));
                // Uptime — /proc/uptime's first field, humanized.
                if let Ok(uptime) = utils::read_small(Path::new("/proc/uptime"), 64) {
                    if let Some(secs) = uptime
                        .split_whitespace()
                        .next()
                        .and_then(|v| v.split('.').next())
                        .and_then(|v| v.parse::<u64>().ok())
                    {
                        res.push(format!(
                            "uptime: {} days {}h",
                            secs / 86_400,
                            (secs % 86_400) / 3_600
                        ));
                    }
                }
            }
            Err(err) => {
                res.skip_reason = Some(err.skip_reason());
            }
        }
        res
    }

    /// sudo package version -> known CVE ranges, read from the dpkg status
    /// database (zero-fork). Non-dpkg hosts skip with a platform reason.
    /// Kernel version hints were dropped (v0.2.3): distro kernels never
    /// match upstream ranges — Ubuntu/Debian patch in place — so the check
    /// produced only noise on real hosts (triage verdict).
    fn check_sudo_version_cves(&self) -> AuditResult {
        let mut res = AuditResult::new("System", "sudo version CVE hints");
        let db = cve::dpkg_versions();
        match db.get("sudo") {
            Some(version) => {
                let hints = cve::hints_for("sudo", version);
                if hints.is_empty() {
                    res.push(format!(
                        "sudo {version} — no known CVE hints (hint table covers CVE-2019-14287, CVE-2021-3156, CVE-2023-22809, CVE-2025-32463)"
                    ));
                } else {
                    for hint in hints {
                        if cve::distro_changelog_mentions_cve("sudo", hint.id) {
                            res.push(format!(
                                "sudo {version} — {}: {} — distro changelog documents the fix (backported); not treated as a finding",
                                hint.id, hint.note
                            ));
                        } else {
                            res.push(cve::render_hint("sudo", version, hint));
                            res.raise(Severity::Low);
                        }
                    }
                }
            }
            None => {
                res.skip_reason = Some(SkipReason::UnsupportedPlatform {
                    detail: "no sudo entry in the dpkg status database".to_string(),
                });
            }
        }
        res
    }

    fn check_aslr(&self) -> AuditResult {
        let mut res = AuditResult::new("System", "ASLR (kernel.randomize_va_space)");
        match utils::read_small(Path::new("/proc/sys/kernel/randomize_va_space"), 64) {
            Ok(value) => match value.trim() {
                "0" => {
                    res.push("randomize_va_space=0 — ASLR fully disabled".to_string());
                    res.raise(Severity::High);
                }
                "1" => {
                    res.push(
                        "randomize_va_space=1 — conservative randomization (no heap randomization)"
                            .to_string(),
                    );
                    res.raise(Severity::Low);
                }
                "2" => {
                    res.push("randomize_va_space=2 — full randomization".to_string());
                }
                other => {
                    res.push(format!("unexpected value: {other}"));
                }
            },
            Err(err) => {
                res.skip_reason = Some(err.skip_reason());
            }
        }
        res
    }

    fn check_kptr_restrict(&self) -> AuditResult {
        let mut res = AuditResult::new("System", "Kernel pointer exposure (kernel.kptr_restrict)");
        match utils::read_small(Path::new("/proc/sys/kernel/kptr_restrict"), 64) {
            Ok(value) => match value.trim() {
                "0" => {
                    res.push(
                        "kptr_restrict=0 — kernel pointers visible to unprivileged users".to_string(),
                    );
                    res.raise(Severity::Medium);
                }
                "1" => {
                    res.push(
                        "kptr_restrict=1 — kernel pointers hidden from unprivileged users".to_string(),
                    );
                }
                "2" => {
                    res.push("kptr_restrict=2 — kernel pointers always hidden".to_string());
                }
                other => {
                    res.push(format!("unexpected value: {other}"));
                }
            },
            Err(err) => {
                res.skip_reason = Some(err.skip_reason());
            }
        }
        res
    }

    /// PATH of the auditor process = the current user's environment.
    fn check_path_env(&self) -> AuditResult {
        let mut res = AuditResult::new("System", "PATH hygiene (auditor process environment)");
        match std::env::var("PATH") {
            Ok(path) => {
                for (index, entry) in path.split(':').enumerate() {
                    if entry.is_empty() {
                        res.push(format!(
                            "empty PATH element at position {index} — resolves to the current directory"
                        ));
                        res.raise(Severity::High);
                        continue;
                    }
                    if !entry.starts_with('/') {
                        // Covers ".", "./bin", "bin", "../x" — execvp
                        // resolves every non-absolute entry against the
                        // current directory, the same risk class as an
                        // empty element.
                        res.push(format!(
                            "relative PATH element '{entry}' at position {index} — resolves against the current directory"
                        ));
                        res.raise(Severity::High);
                        continue;
                    }
                    // follow (not lstat): symlinked PATH entries (usrmerge
                    // `/bin -> /usr/bin`) are judged by their target dir.
                    match utils::follow_metadata(Path::new(entry)) {
                        Ok(meta) => {
                            if meta.is_dir() && utils::is_world_writable(&meta) {
                                res.push(format!(
                                    "PATH entry '{entry}' is world-writable ({}) — binaries can be swapped by any user",
                                    utils::mode_string(meta.permissions().mode())
                                ));
                                res.raise(Severity::High);
                            }
                        }
                        Err(_) => {} // non-existent entry — common, not a finding by itself
                    }
                }
                if res.findings.is_empty() {
                    res.push("no relative, empty or world-writable PATH entries".to_string());
                }
            }
            Err(_) => {
                res.skip_reason = Some(SkipReason::NotApplicable {
                    detail: "PATH is not set".to_string(),
                });
            }
        }
        res
    }

    /// Credential-like variables in the auditor's own environment
    /// (`AWS_SECRET_ACCESS_KEY`, `GITHUB_TOKEN`, ...). Values are masked —
    /// only the variable name and length are reported. The matcher is
    /// suffix/prefix based with explicit noise exclusions: bare substring
    /// matching (`contains("TOKEN")`) pulled in desktop session tokens
    /// like `XDG_ACTIVATION_TOKEN` and `SSH_ASKPASS` as false Mediums.
    fn check_env_secrets(&self) -> AuditResult {
        let mut res = AuditResult::new("System", "Credential-like environment variables");
        let mut scanned = 0usize;

        for (name, value) in std::env::vars_os() {
            // `vars()` panics on any non-UTF-8 entry (documented std
            // behavior) — a hostile or corrupt environment must not abort
            // the audit. Non-UTF-8 names/values are skipped instead.
            let (Some(name), Some(value)) = (name.to_str(), value.to_str()) else {
                continue;
            };
            if value.is_empty() {
                continue;
            }
            scanned += 1;
            let upper = name.to_uppercase();
            if is_secret_env_name(&upper) {
                res.push(format!(
                    "env '{name}' is set (value masked, {} chars)",
                    value.len()
                ));
                res.raise(Severity::Medium);
            }
        }

        // SSH_ASKPASS holds a helper PATH, not a credential — one Info line
        // (a malicious askpass harvests passphrases) instead of a Medium.
        match std::env::var("SSH_ASKPASS") {
            Ok(value) if !value.is_empty() => {
                res.push(format!(
                    "env 'SSH_ASKPASS' = {value} — askpass helper path (not a credential)"
                ));
                res.raise(Severity::Info);
            }
            _ => {}
        }

        // Proxy URLs with embedded user:pass@host credentials.
        for var in ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY"] {
            if let Ok(value) = std::env::var(var) {
                if value.contains('@') {
                    res.push(format!(
                        "env '{var}' carries proxy credentials (user:pass@host, value masked)"
                    ));
                    res.raise(Severity::Medium);
                }
            }
        }

        if res.findings.is_empty() {
            res.push(format!(
                "no credential-like variables in the auditor environment ({scanned} variables scanned)"
            ));
        }

        // /etc/environment (parsed the same way, values masked).
        match utils::read_small(Path::new("/etc/environment"), 32 * 1024) {
            Ok(content) => {
                for line in content.lines() {
                    let line = line.trim();
                    if line.is_empty() || line.starts_with('#') {
                        continue;
                    }
                    if let Some((name, value)) = line.split_once('=') {
                        let upper = name.to_uppercase();
                        if is_secret_env_name(&upper) && !value.trim().is_empty() {
                            res.push(format!(
                                "/etc/environment: '{name}' is set (value masked)"
                            ));
                            res.raise(Severity::Medium);
                        }
                    }
                }
            }
            Err(_) => {} // absent or unreadable — not a finding by itself
        }
        res
    }
}

/// Environment names that must never count as credentials — desktop
/// session tokens and toolkit variables with zero escalation value.
const ENV_NAME_EXCLUDES: &[&str] = &["XDG_", "GDK_", "GTK_", "DESKTOP_", "SSH_AUTH_SOCK"];

/// Credential-shaped env name: explicit suffixes or a known cloud/cluster
/// name. `XDG_ACTIVATION_TOKEN` fails here (prefix exclusion), while
/// `GITHUB_TOKEN`, `HCLOUD_TOKEN` and `APP_PASSWORD` pass.
pub fn is_secret_env_name(upper: &str) -> bool {
    if ENV_NAME_EXCLUDES.iter().any(|p| upper.starts_with(p)) {
        return false;
    }
    const SUFFIXES: &[&str] = &[
        "PASSWORD",
        "PASSWD",
        "SECRET",
        "API_KEY",
        "API_TOKEN",
        "ACCESS_KEY",
        "PRIVATE_KEY",
        "SERVICE_ACCOUNT",
        "SESSION_TOKEN",
        "AUTH_TOKEN",
        "TOKEN",
    ];
    SUFFIXES.iter().any(|s| upper.ends_with(s))
        || crate::modules::cloud::CLOUD_ENV_VARS.iter().any(|known| *known == upper)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_os_release_fixture() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("os-release");
        std::fs::write(
            &path,
            "NAME=\"Ubuntu\"\nID=ubuntu\nVERSION_ID=\"22.04\"\n# a comment\nPRETTY_NAME='Ubuntu 22.04 LTS'\n",
        )
        .unwrap();

        let content = std::fs::read_to_string(&path).unwrap();
        let vars = parse_os_release(&content);
        assert_eq!(vars.get("ID").map(String::as_str), Some("ubuntu"));
        assert_eq!(
            vars.get("PRETTY_NAME").map(String::as_str),
            Some("Ubuntu 22.04 LTS")
        );
        assert_eq!(distro_family(vars["ID"].as_str()), DistroFamily::Debian);
    }

    #[test]
    fn distro_families_cover_required_branches() {
        assert_eq!(distro_family("debian"), DistroFamily::Debian);
        assert_eq!(distro_family("rhel"), DistroFamily::Rhel);
        assert_eq!(distro_family("alpine"), DistroFamily::Alpine);
        assert_eq!(distro_family("arch"), DistroFamily::Arch);
        assert_eq!(distro_family("templeos"), DistroFamily::Unknown);
    }

    #[test]
    fn env_name_matcher_excludes_desktop_noise() {
        // Real FPs from a desktop run — must NOT be credentials.
        assert!(!is_secret_env_name("XDG_ACTIVATION_TOKEN"));
        assert!(!is_secret_env_name("SSH_ASKPASS"));
        assert!(!is_secret_env_name("KUBECONFIG"));
        assert!(!is_secret_env_name("SSH_AUTH_SOCK"));
        // Real credentials — must match.
        assert!(is_secret_env_name("AWS_SECRET_ACCESS_KEY"));
        assert!(is_secret_env_name("GITHUB_TOKEN"));
        assert!(is_secret_env_name("HCLOUD_TOKEN"));
        assert!(is_secret_env_name("APP_PASSWORD"));
        assert!(is_secret_env_name("OPENAI_API_KEY"));
        assert!(is_secret_env_name("GOOGLE_APPLICATION_CREDENTIALS"));
    }
}
