//! software.rs — installed packages and privesc-relevant tooling.
//!
//! Package counts are read straight from the package databases that are
//! plain files (dpkg status, apk installed, pacman local dir) — no
//! `dpkg`/`apk`/`pacman` forks. RPM databases are binary/sqlite and are
//! reported as an unsupported-platform skip rather than guessed at.

use std::collections::BTreeSet;
use std::path::Path;

use crate::core::cve;
use crate::core::types::{AuditModule, AuditResult, Severity, SkipReason};
use crate::core::utils;

pub struct SoftwareModule;

/// Tools whose presence meaningfully helps a local attacker (linpeas
/// "Useful software" section, curated — no trivially-present coreutils).
const INTERESTING_TOOLS: &[&str] = &[
    "gcc",
    "g++",
    "clang",
    "make",
    "python",
    "python2",
    "python3",
    "perl",
    "ruby",
    "php",
    "node",
    "npm",
    "java",
    "go",
    "rustc",
    "nc",
    "ncat",
    "netcat",
    "socat",
    "nmap",
    "tcpdump",
    "tshark",
    "wireshark",
    "wget",
    "curl",
    "docker",
    "podman",
    "kubectl",
    "mysql",
    "mariadb",
    "psql",
    "sqlite3",
    "gdb",
    "strace",
    "ltrace",
    "radare2",
    "rizin",
];

/// Count installed `Package:` stanzas of the dpkg status database. Stanzas
/// with `Status: deinstall ok config-files` (removed, not yet purged) are
/// NOT installed — counting them inflated the total and listed tools whose
/// binaries are gone (same rule `cve::dpkg_versions_from` applies).
#[allow(dead_code)]
fn count_dpkg_packages() -> Result<(usize, BTreeSet<String>), crate::core::types::AuditError> {
    let mut count = 0usize;
    let mut names = BTreeSet::new();
    let mut current: Option<String> = None;
    let mut installed = false;
    let commit = |current: &mut Option<String>, installed: bool, count: &mut usize, names: &mut BTreeSet<String>| {
        if installed {
            if let Some(name) = current.take() {
                *count += 1;
                names.insert(name);
            }
        }
        *current = None;
    };
    utils::for_each_line(Path::new("/var/lib/dpkg/status"), |line| {
        if line.trim().is_empty() {
            commit(&mut current, installed, &mut count, &mut names);
            installed = false;
        } else if let Some(name) = line.strip_prefix("Package: ") {
            current = Some(name.trim().to_string());
        } else if let Some(status) = line.strip_prefix("Status: ") {
            installed = status.trim() == "install ok installed";
        }
    })?;
    commit(&mut current, installed, &mut count, &mut names);
    Ok((count, names))
}

impl AuditModule for SoftwareModule {
    fn id(&self) -> &'static str {
        "software"
    }

    fn audit(&self) -> Vec<AuditResult> {
        vec![
            self.check_packages(),
            self.check_package_cves(),
            self.check_tools(),
            self.check_snap_flatpak(),
            self.check_user_package_dirs(),
        ]
    }
}

impl SoftwareModule {
    fn check_packages(&self) -> AuditResult {
        let mut res = AuditResult::new("Software", "Installed packages");

        // Debian/Ubuntu/Kali family (shared OnceLock cache with check_package_cves).
        let dpkg_db = cve::dpkg_versions();
        if !dpkg_db.is_empty() {
            let count = dpkg_db.len();
            res.push(format!("{count} packages installed (dpkg status database)"));
            let interesting: Vec<&str> = INTERESTING_TOOLS
                .iter()
                .filter(|tool| dpkg_db.contains_key(**tool))
                .copied()
                .collect();
            if !interesting.is_empty() {
                res.push(format!("installed by name: {}", interesting.join(", ")));
            }
            return res;
        }

        // Alpine — /lib/apk/db/installed is a plain text database.
        let mut apk_count = 0usize;
        if utils::for_each_line(Path::new("/lib/apk/db/installed"), |line| {
            if line.starts_with("P:") {
                apk_count += 1;
            }
        })
        .is_ok()
            && apk_count > 0
        {
            res.push(format!("{apk_count} packages installed (apk database)"));
            return res;
        }

        // Arch — /var/lib/pacman/local/<name>-<ver>/ directories. Filter to
        // directories only: pacman >= 6.0 also stores the `.alpm_db_version`
        // metadata file here, which is not a package.
        if let Ok(entries) = std::fs::read_dir("/var/lib/pacman/local") {
            let count = entries.flatten().filter(|e| e.path().is_dir()).count();
            if count > 0 {
                res.push(format!("{count} packages installed (pacman local database)"));
                return res;
            }
        }

        // RHEL family: the rpm database is binary/sqlite — guessing would be
        // worse than admitting the gap.
        if Path::new("/var/lib/rpm").exists() {
            res.skip_reason = Some(SkipReason::UnsupportedPlatform {
                detail: "rpm database is not a plain file — install a package count manually"
                    .to_string(),
            });
            return res;
        }

        res.skip_reason = Some(SkipReason::NotApplicable {
            detail: "no dpkg/apk/pacman/rpm database found".to_string(),
        });
        res
    }

    /// Binaries reachable through the auditor's own PATH.
    fn check_tools(&self) -> AuditResult {
        let mut res = AuditResult::new("Software", "Privesc-relevant tools on PATH");
        let path = std::env::var("PATH").unwrap_or_default();

        let mut found: Vec<&str> = Vec::new();
        for tool in INTERESTING_TOOLS {
            for dir in path.split(':') {
                if dir.is_empty() {
                    continue;
                }
                if Path::new(dir).join(tool).is_file() {
                    found.push(tool);
                    break;
                }
            }
        }

        if found.is_empty() {
            res.push("none of the interesting tools are on PATH".to_string());
        } else {
            res.push(format!(
                "available: {} — script/compile/relay capability",
                found.join(", ")
            ));
        }
        res
    }

    /// Package-version CVE hints (dpkg database, zero-fork). Every line is
    /// explicitly a *hint*: distro backports routinely fix the flaw without
    /// bumping the upstream version.
    fn check_package_cves(&self) -> AuditResult {
        let mut res = AuditResult::new("Software", "Package version CVE hints");

        // (package name in the db, product key in the CVE table)
        const SCANNED_PACKAGES: &[(&str, &str)] = &[
            ("sudo", "sudo"),
            ("policykit-1", "polkit"),
            ("polkitd", "polkit"),
            ("openssh-server", "openssh-server"),
            ("vim", "vim"),
            ("libc6", "libc6"),
            ("screen", "screen"),
        ];

        let db = cve::dpkg_versions();
        if db.is_empty() {
            res.skip_reason = Some(SkipReason::UnsupportedPlatform {
                detail: "no dpkg status database (rpm/apk/pacman hosts: CVE hints need a version source)"
                    .to_string(),
            });
            return res;
        }

        let mut hints = 0usize;
        let mut backported = 0usize;
        let mut versions = 0usize;
        for (package, product) in SCANNED_PACKAGES {
            let Some(version) = db.get(*package) else {
                continue;
            };
            versions += 1;
            for hint in cve::hints_for(product, version) {
                if cve::distro_changelog_mentions_cve(package, hint.id) {
                    // The distro changelog documents the fix — an upstream
                    // range comparison here would be a false positive
                                       // (Ubuntu patched sudo 1.9.15p5 in place).
                    res.push(format!(
                        "{package} ({product}) {version} — {}: {} — distro changelog documents the fix (backported); not treated as a finding",
                        hint.id, hint.note
                    ));
                    backported += 1;
                } else {
                    res.push(cve::render_hint(
                        &format!("{package} ({product})"),
                        version,
                        hint,
                    ));
                    res.raise(Severity::Low);
                    hints += 1;
                }
            }
        }

        if hints == 0 && backported == 0 {
            res.push(format!(
                "{versions} audited package version(s) found — no known CVE hints (hint table: sudo, polkit, openssh-server, vim, libc6, screen)"
            ));
        } else if hints == 0 {
            res.push(format!(
                "{backported} upstream-range hint(s) resolved as distro backports via the local changelog"
            ));
        }
        res
    }

    /// Snap / Flatpak package stores — reconnaissance inventory.
    fn check_snap_flatpak(&self) -> AuditResult {
        let mut res = AuditResult::new("Software", "Snap & Flatpak installed packages");

        let mut snaps = 0usize;
        if let Ok(entries) = std::fs::read_dir("/var/lib/snapd/snaps") {
            snaps = entries
                .flatten()
                .filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some("snap"))
                .count();
        }
        if snaps > 0 {
            res.push(format!("{snaps} snap package(s) installed"));
        }

        let mut flatpaks = 0usize;
        for dir in ["/var/lib/flatpak/app", "/usr/local/share/flatpak/app"] {
            if let Ok(entries) = std::fs::read_dir(dir) {
                flatpaks += entries.flatten().count();
            }
        }
        if flatpaks > 0 {
            res.push(format!("{flatpaks} flatpak app(s) installed (system)"));
        }

        if snaps == 0 && flatpaks == 0 {
            res.push("no snap/flatpak packages found".to_string());
        }
        res
    }

    /// User-writable package trees: pip --user, cargo, go binaries, gem
    /// homes. Anything installed here executes with user privileges and is
    /// a natural PATH-hijack neighborhood.
    fn check_user_package_dirs(&self) -> AuditResult {
        let mut res = AuditResult::new("Software", "User-local package directories");
        let entries = match utils::read_passwd_entries() {
            Ok(entries) => entries,
            Err(err) => {
                res.skip_reason = Some(err.skip_reason());
                return res;
            }
        };

        let mut checked = 0usize;
        let mut listed = 0usize;
        for entry in entries.iter().filter(|e| utils::has_login_shell(&e.shell)) {
            let candidates = [
                format!("{}/.local/lib/python3*/site-packages", entry.home),
                format!("{}/.cargo/bin", entry.home),
                format!("{}/go/bin", entry.home),
                format!("{}/.gem/ruby", entry.home),
                format!("{}/.npm-global", entry.home),
            ];
            for candidate in candidates {
                for base in expand_glob(&candidate) {
                    if let Ok(read) = std::fs::read_dir(&base) {
                        let count = read.flatten().count();
                        if count > 0 {
                            checked += 1;
                            if listed < 10 {
                                listed += 1;
                                res.push(format!("{}: {count} entries", base.display()));
                            }
                        }
                    }
                }
            }
        }

        if checked == 0 {
            res.push("no user-local package directories with content".to_string());
        }
        res
    }
}

/// Expand a path pattern whose components may each carry a single `*`
/// wildcard (`~/.local/lib/python3*/site-packages`). The pre-fix version
/// only matched the last component, so `python3*/site-packages` never
/// resolved — the parent directory holding the star was never scanned.
/// Starless patterns yield themselves; unmatched patterns yield nothing.
fn expand_glob(pattern: &str) -> Vec<std::path::PathBuf> {
    let path = Path::new(pattern);
    let mut current = vec![std::path::PathBuf::new()];
    for component in path.components() {
        match component {
            std::path::Component::RootDir => {
                current = vec![std::path::PathBuf::from("/")];
            }
            std::path::Component::CurDir => {}
            // Windows-only — unreachable on the audit platform.
            std::path::Component::Prefix(_) => {}
            std::path::Component::ParentDir => {
                for base in &mut current {
                    *base = base
                        .parent()
                        .map(|p| p.to_path_buf())
                        .unwrap_or_else(|| base.clone());
                }
            }
            std::path::Component::Normal(part) => {
                let part = part.to_string_lossy().to_string();
                let mut next = Vec::new();
                for base in &current {
                    if part.contains('*') {
                        let Some((prefix, suffix)) = part.split_once('*') else {
                            continue;
                        };
                        let Ok(entries) = std::fs::read_dir(base) else {
                            continue;
                        };
                        for entry in entries.flatten() {
                            let name = entry.file_name().to_string_lossy().to_string();
                            if name.starts_with(prefix) && name.ends_with(suffix) {
                                next.push(base.join(&name));
                            }
                        }
                    } else {
                        next.push(base.join(&part));
                    }
                }
                current = next;
            }
        }
    }
    current
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_expands_star_in_directory_components() {
        // Pre-fix: `*` only matched the last component — a star in a parent
        // directory (`python3*/site-packages`) resolved to nothing and the
        // user site-packages tree was never scanned.
        let dir = tempfile::tempdir().unwrap();
        let py = dir.path().join(".local/lib/python3.11/site-packages");
        std::fs::create_dir_all(&py).unwrap();
        std::fs::write(py.join("pkg.py"), "x").unwrap();

        let pattern = format!("{}/.local/lib/python3*/site-packages", dir.path().display());
        let matches = expand_glob(&pattern);
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0], py);

        // Unmatched star → empty vector, not the raw pattern.
        let pattern = format!("{}/.local/lib/python99*/site-packages", dir.path().display());
        assert!(expand_glob(&pattern).is_empty());

        // Starless pattern yields itself.
        let plain = dir.path().join(".cargo/bin");
        std::fs::create_dir_all(&plain).unwrap();
        assert_eq!(expand_glob(&plain.display().to_string()), vec![plain]);
    }

    #[test]
    fn counts_dpkg_stanzas() {
        let dir = tempfile::tempdir().unwrap();
        let status = dir.path().join("status");
        std::fs::write(
            &status,
            "Package: bash\nStatus: install ok installed\n\nPackage: nmap\nStatus: install ok installed\n\n",
        )
        .unwrap();

        let mut count = 0usize;
        let mut names = BTreeSet::new();
        utils::for_each_line(&status, |line| {
            if let Some(name) = line.strip_prefix("Package: ") {
                count += 1;
                names.insert(name.trim().to_string());
            }
        })
        .unwrap();
        assert_eq!(count, 2);
        assert!(names.contains("nmap"));
    }
}
