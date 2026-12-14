//! Version-range CVE hint tables — the zero-fork equivalent of linpeas'
//! "sudo version might be vulnerable" checks.
//!
//! Design rules:
//! - hints are *hints*: every rendering carries the fixed version and a
//!   "verify distro patch level" caveat, because distributions routinely
//!   backport fixes without bumping the upstream version number;
//! - version parsing is deliberately forgiving: dpkg epochs (`2:9.0...`)
//!   are stripped, sudo patch suffixes (`1.9.17p1`) and Debian revisions
//!   (`9.0.1443-1ubuntu4`) parse into extra numeric segments;
//! - the dpkg version database is read once from /var/lib/dpkg/status —
//!   no `dpkg-query` fork, no `sudo` invocation;
//! - hints whose CVE id already appears in the distro's own changelog
//!   (`/usr/share/doc/<pkg>/changelog.Debian.gz`) are annotated for review
//!   — Ubuntu patched sudo 1.9.15p5 in-place for CVE-2025-32463, so an
//!   upstream-range comparison alone would false-positive for years.

use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use crate::core::utils;

/// One known CVE affecting a half-open version range of one product.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CveHint {
    /// Product key matched against package names (`sudo`, `polkit`, `libc6`).
    pub product: &'static str,
    pub id: &'static str,
    /// Lowest affected version, inclusive.
    pub min_inclusive: &'static str,
    /// First fixed version, exclusive.
    pub max_exclusive: &'static str,
    /// One-line description including the fixing version.
    pub note: &'static str,
}

/// Curated privilege-escalation-relevant CVEs (the linpeas-classic set).
/// Ranges follow upstream advisories; distro backports are the auditor's
/// job to verify — the note column says so where it matters.
pub const CVE_TABLE: &[CveHint] = &[
    CveHint {
        product: "sudo",
        id: "CVE-2019-14287",
        min_inclusive: "1.8.0",
        max_exclusive: "1.8.28",
        note: "runas uid -1/-4294967295 bypass (fixed 1.8.28)",
    },
    CveHint {
        product: "sudo",
        id: "CVE-2021-3156",
        min_inclusive: "1.8.2",
        max_exclusive: "1.9.5p2",
        note: "Baron Samedit heap overflow (fixed 1.9.5p2)",
    },
    CveHint {
        product: "sudo",
        id: "CVE-2023-22809",
        min_inclusive: "1.9.0",
        max_exclusive: "1.9.12p2",
        note: "sudoedit -s EDITOR env bypass (fixed 1.9.12p2)",
    },
    CveHint {
        product: "sudo",
        id: "CVE-2025-32463",
        min_inclusive: "1.9.14",
        max_exclusive: "1.9.17p1",
        note: "chroot option escape to root (fixed 1.9.17p1)",
    },
    CveHint {
        product: "polkit",
        id: "CVE-2021-4034",
        min_inclusive: "0.0",
        max_exclusive: "0.120",
        note: "PwnKit pkexec memory corruption — distro patches usually fix without a version bump; verify the changelog",
    },
    CveHint {
        product: "openssh-server",
        id: "CVE-2024-6387",
        min_inclusive: "8.5p1",
        max_exclusive: "9.8p1",
        note: "regreSSHion SIGALOTTO signal race RCE (fixed 9.8p1; distro backports apply)",
    },
    CveHint {
        product: "screen",
        id: "CVE-2017-5618",
        min_inclusive: "4.0",
        max_exclusive: "4.5.1",
        note: "suid logfile race (fixed 4.5.1)",
    },
    CveHint {
        product: "vim",
        id: "CVE-2019-12735",
        min_inclusive: "7.4",
        max_exclusive: "8.1.1365",
        note: "modeline command execution (fixed 8.1.1365)",
    },
    CveHint {
        product: "libc6",
        id: "CVE-2023-4911",
        min_inclusive: "2.35",
        max_exclusive: "2.39",
        note: "Looney Tunables GLIBC_TUNABLES overflow (fixed 2.39; distro backports apply)",
    },
];

/// Parse a version string into comparable numeric segments.
///
/// - dpkg epochs (`2:9.0.1443`) are stripped;
/// - the Debian/Ubuntu revision after the first `-` followed by a digit
///   (`1.9.17-1ubuntu1`, `5.15.0-97.107`) is dropped: revisions are distro
///   patch levels, not upstream versions, and must not extend a CVE range
///   comparison;
/// - per dot/dash segment: leading digits form the main number, and an
///   optional trailing letter+digit run (`p1`, `1ubuntu4`) forms one extra
///   numeric segment — so `1.9.17p1` > `1.9.17` and `1ubuntu5.2` parses;
/// - segments without digits contribute nothing (`generic`, `p`).
pub fn parse_version(version: &str) -> Vec<u64> {
    let version = version.trim();
    // Strip a purely numeric dpkg epoch prefix (`2:9.0...`).
    let version = match version.split_once(':') {
        Some((epoch, rest)) if !epoch.is_empty() && epoch.chars().all(|c| c.is_ascii_digit()) => {
            rest
        }
        _ => version,
    };
    // Drop the distro revision (`-1ubuntu1`, `-97.107`) — only when the
    // character right after the dash starts the numeric revision.
    let version = match version.find('-') {
        Some(pos) if version[pos + 1..].starts_with(|c: char| c.is_ascii_digit()) => {
            &version[..pos]
        }
        _ => version,
    };

    let mut out = Vec::new();
    for segment in version.split(|c| c == '.' || c == '-' || c == '_') {
        let mut chars = segment.chars().peekable();
        // Leading digit run — the main segment number.
        let mut main = String::new();
        while let Some(c) = chars.peek() {
            if c.is_ascii_digit() {
                main.push(*c);
                chars.next();
            } else {
                break;
            }
        }
        if let Ok(n) = main.parse::<u64>() {
            out.push(n);
        }
        // Optional letter+digit patch run after the main number (`17p1`).
        if chars.peek().map(|c| c.is_ascii_alphabetic()).unwrap_or(false) {
            let mut patch = String::new();
            for c in chars.by_ref() {
                if c.is_ascii_digit() {
                    patch.push(c);
                } else if !patch.is_empty() {
                    break;
                }
            }
            if let Ok(n) = patch.parse::<u64>() {
                out.push(n);
            }
        }
    }
    out
}

/// Lexicographic comparison with zero padding: `version_lt(a, b)` is true
/// when `a` sorts strictly before `b` (`1.9.17` < `1.9.17p1`).
pub fn version_lt(a: &[u64], b: &[u64]) -> bool {
    let len = a.len().max(b.len());
    for index in 0..len {
        let left = a.get(index).copied().unwrap_or(0);
        let right = b.get(index).copied().unwrap_or(0);
        if left != right {
            return left < right;
        }
    }
    false
}

/// All CVE hints whose range covers `version` for `product`.
pub fn hints_for(product: &str, version: &str) -> Vec<&'static CveHint> {
    let parsed = parse_version(version);
    if parsed.is_empty() {
        return Vec::new();
    }
    CVE_TABLE
        .iter()
        .filter(|hint| {
            hint.product == product
                && !version_lt(&parsed, &parse_version(hint.min_inclusive))
                && version_lt(&parsed, &parse_version(hint.max_exclusive))
        })
        .collect()
}

/// One CVE-table line rendered for a report (hint-only wording included).
/// The table's `note` already names the fixing version — no repetition.
pub fn render_hint(product: &str, version: &str, hint: &CveHint) -> String {
    format!(
        "{product} {version} — {}: {} — hint only: verify the distro patch level",
        hint.id, hint.note
    )
}

/// True when the distro changelog mentions this CVE. A mention can describe
/// pending work, so callers must keep the version hint active. Reads
/// `/usr/share/doc/<pkg>/changelog.*` locally and caches per (package, CVE).
pub fn distro_changelog_mentions_cve(package: &str, cve: &str) -> bool {
    static CACHE: OnceLock<Mutex<HashMap<(String, String), bool>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let key = (package.to_string(), cve.to_string());
    if let Ok(map) = cache.lock() {
        if let Some(hit) = map.get(&key) {
            return *hit;
        }
    }
    let hit = changelog_dirs_for(package)
        .iter()
        .any(|dir| changelog_mentions_cve_in(dir, cve));
    if let Ok(mut map) = cache.lock() {
        map.insert(key, hit);
    }
    hit
}

pub(crate) fn render_distro_hint(
    product: &str,
    version: &str,
    hint: &CveHint,
    mentioned: bool,
) -> String {
    let mut message = render_hint(product, version, hint);
    if mentioned {
        message.push_str("; local changelog mentions this CVE, fix status unverified");
    }
    message
}

/// Document directories that may carry the package's distro changelog.
fn changelog_dirs_for(package: &str) -> Vec<PathBuf> {
    vec![Path::new("/usr/share/doc").join(package)]
}

/// Scan one doc directory's changelog variants for the CVE id.
/// Testable with an arbitrary directory — unit tests feed fixture files.
fn changelog_mentions_cve_in(dir: &Path, cve: &str) -> bool {
    for name in ["changelog.Debian.gz", "changelog.gz", "changelog.Debian", "changelog"] {
        let path = dir.join(name);
        if !path.is_file() {
            continue;
        }
        let found = if name.ends_with(".gz") {
            let Ok(raw) = fs::read(&path) else {
                continue;
            };
            let mut decoded = Vec::new();
            if flate2::read::MultiGzDecoder::new(&raw[..])
                .read_to_end(&mut decoded)
                .is_err()
            {
                continue;
            }
            String::from_utf8_lossy(&decoded).contains(cve)
        } else {
            let Ok(text) = fs::read_to_string(&path) else {
                continue;
            };
            text.contains(cve)
        };
        if found {
            return true;
        }
    }
    false
}

/// `package name -> version` parsed once from the dpkg status database.
/// Only packages in the `install ok installed` state are kept — removed
/// packages (`deinstall ok config-files`) must not feed CVE hints.
pub fn dpkg_versions() -> &'static HashMap<String, String> {
    static DB: OnceLock<HashMap<String, String>> = OnceLock::new();
    DB.get_or_init(|| dpkg_versions_from(Path::new("/var/lib/dpkg/status")))
}

/// Testable core of [`dpkg_versions`]: parse one dpkg status file.
pub fn dpkg_versions_from(path: &Path) -> HashMap<String, String> {
    let mut db: HashMap<String, String> = HashMap::new();
    let mut pending: Option<String> = None;
    let mut pending_installed = false;
    let _ = utils::for_each_line(path, |line| {
        if let Some(name) = line.strip_prefix("Package: ") {
            pending = Some(name.trim().to_string());
            pending_installed = false;
        } else if line.starts_with("Status: ") {
            pending_installed = line
                .strip_prefix("Status: ")
                .map(|s| s.trim() == "install ok installed")
                .unwrap_or(false);
        } else if let Some(version) = line.strip_prefix("Version: ") {
            if pending_installed {
                if let Some(name) = pending.take() {
                    db.insert(name, version.trim().to_string());
                }
            }
        }
    });
    db
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn distro_changelog_detects_cve_mentions() {
        let dir = tempfile::tempdir().unwrap();
        let doc = dir.path().join("sudo");
        std::fs::create_dir_all(&doc).unwrap();

        // Compressed changelog mentioning the CVE (Ubuntu ships .gz).
        let mut enc =
            flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(
            b"sudo (1.9.15p5-3ubuntu5.24.04.1) noble-security; urgency=high\n\n  \
               * SECURITY UPDATE: chroot escape\n    - CVE-2025-32463\n",
        )
        .unwrap();
        let gz = enc.finish().unwrap();
        std::fs::write(doc.join("changelog.Debian.gz"), gz).unwrap();

        assert!(changelog_mentions_cve_in(&doc, "CVE-2025-32463"));
        assert!(!changelog_mentions_cve_in(&doc, "CVE-2024-99999"));

        // Uncompressed variant also matches.
        std::fs::remove_file(doc.join("changelog.Debian.gz")).unwrap();
        std::fs::write(
            doc.join("changelog.Debian"),
            "sudo (1.9.15p5-3ubuntu5.24.04.1) noble-security; urgency=high\n\n  \
               * SECURITY UPDATE: chroot escape\n    - CVE-2025-32463\n",
        )
        .unwrap();
        assert!(changelog_mentions_cve_in(&doc, "CVE-2025-32463"));

        // No changelog file at all → false (hint stays active).
        std::fs::remove_file(doc.join("changelog.Debian")).unwrap();
        assert!(!changelog_mentions_cve_in(&doc, "CVE-2025-32463"));
    }

    #[test]
    fn pending_fix_in_changelog_retains_version_hint() {
        let dir = tempfile::tempdir().unwrap();
        let hint = &CVE_TABLE[0];
        fs::write(
            dir.path().join("changelog.Debian"),
            format!("{}: tracked; fix pending.\n", hint.id),
        )
        .unwrap();
        let mentioned = changelog_mentions_cve_in(dir.path(), hint.id);
        assert!(mentioned);

        let output = render_distro_hint("sudo", "1.8.27", hint, mentioned);
        assert!(output.contains("hint only: verify the distro patch level"));
        assert!(output.contains("fix status unverified"));
    }

    // Kernel hints were dropped in v0.2.3 (check removed with them —
    // distro kernels never match upstream ranges), so the table now covers
    // userspace packages only.

    #[test]
    fn dpkg_status_filters_removed_packages() {
        let dir = tempfile::tempdir().unwrap();
        let status = dir.path().join("status");
        std::fs::write(
            &status,
            "Package: sudo\n\
             Status: install ok installed\n\
             Version: 1.9.17-1ubuntu1\n\
             \n\
             Package: vim\n\
             Status: deinstall ok config-files\n\
             Version: 9.1.9999\n\
             \n\
             Package: curl\n\
             Status: install ok half-configured\n\
             Version: 8.99\n",
        )
        .unwrap();
        let db = dpkg_versions_from(&status);
        assert_eq!(db.get("sudo").map(String::as_str), Some("1.9.17-1ubuntu1"));
        assert!(!db.contains_key("vim"), "removed package must be skipped");
        assert!(
            !db.contains_key("curl"),
            "non-installed state must be skipped"
        );
    }

    #[test]
    fn distro_revision_does_not_hide_unpatched_upstream() {
        // Pre-fix: `1.9.17-1ubuntu1` parsed as [1,9,17,1,1] and sorted
        // PAST the CVE-2025-32463 ceiling (1.9.17p1) — a false negative.
        assert!(!hints_for("sudo", "1.9.17-1ubuntu1").is_empty());
        assert!(hints_for("sudo", "1.9.17p1").is_empty());
    }

    #[test]
    fn parses_epoch_patch_and_revision_forms() {
        assert_eq!(parse_version("1.9.17p1"), vec![1, 9, 17, 1]);
        assert_eq!(parse_version("1.9.17"), vec![1, 9, 17]);
        // Distro revisions (`-1ubuntu4`, `-97-generic`) are dropped: they
        // are patch levels, not upstream versions (CVE-range correctness).
        assert_eq!(parse_version("2:9.0.1443-1ubuntu4"), vec![9, 0, 1443]);
        assert_eq!(parse_version("0.105-31ubuntu5.2"), vec![0, 105]);
        assert_eq!(parse_version("5.15.0-97-generic"), vec![5, 15, 0]);
        assert_eq!(parse_version("1.9.17-1ubuntu1"), vec![1, 9, 17]);
        assert_eq!(parse_version("8.5p1"), vec![8, 5, 1]);
        assert!(parse_version("generic").is_empty());
        assert!(parse_version("").is_empty());
    }

    #[test]
    fn ordering_handles_patch_suffixes() {
        assert!(version_lt(&parse_version("1.9.5p1"), &parse_version("1.9.5p2")));
        assert!(!version_lt(&parse_version("1.9.17p1"), &parse_version("1.9.17p1")));
        assert!(version_lt(&parse_version("1.9.17"), &parse_version("1.9.17p1")));
        assert!(!version_lt(&parse_version("2.39"), &parse_version("2.4")));
    }

    #[test]
    fn sudo_hints_cover_affected_ranges_only() {
        assert!(hints_for("sudo", "1.9.4").iter().any(|h| h.id == "CVE-2021-3156"));
        assert!(hints_for("sudo", "1.9.12p1").iter().any(|h| h.id == "CVE-2023-22809"));
        // The fixing versions must NOT match their own CVE.
        assert!(!hints_for("sudo", "1.9.5p2").iter().any(|h| h.id == "CVE-2021-3156"));
        assert!(!hints_for("sudo", "1.9.17p1").iter().any(|h| h.id == "CVE-2025-32463"));
        assert!(hints_for("sudo", "1.9.17p1").is_empty());
        // Unparsable version -> no claims at all.
        assert!(hints_for("sudo", "unknown").is_empty());
    }

    #[test]
    fn render_includes_caveat_and_fix() {
        let hint = &CVE_TABLE[1]; // CVE-2021-3156
        let line = render_hint("sudo", "1.9.4", hint);
        assert!(line.contains("CVE-2021-3156"));
        assert!(line.contains("fixed 1.9.5p2"));
        assert!(line.contains("verify the distro patch level"));
    }

    #[test]
    fn dpkg_versions_or_empty_map() {
        // On this host the dpkg db may exist or not — the API must not
        // panic either way; libc6 has a version when the db exists.
        let db = dpkg_versions();
        if !db.is_empty() {
            assert!(db.contains_key("libc6"));
        }
    }
}
