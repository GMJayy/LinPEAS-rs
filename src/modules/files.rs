//! files.rs — filesystem privilege auditing: SUID/SGID binaries, POSIX file
//! capabilities, world-writable executables/directories, /etc/fstab options.
//!
//! 100% userspace Rust: `walkdir` + `std::os::unix::fs` + one `lgetxattr`
//! syscall per executable (no `find`, no `getcap`, no subprocess).
//!
//! False-positive controls (this is where the linpeas signal/noise balance
//! lives):
//! - a distribution whitelist of standard SUID/SGID binaries collapses the
//!   dozens of `passwd`/`sudo`/`mount`... entries into one aggregate line —
//!   only binaries NOT on the list are escalated findings;
//! - binaries owned by the *current user* have no escalation value (the
//!   owner can already rewrite them) and are aggregated as well — this kills
//!   the flood of hits inside rootless container image layers;
//! - Electron `chrome-sandbox` helpers are whitelisted by name suffix;
//! - container/overlay storage, caches and docs/man/icons/fonts trees are
//!   pruned from the walk entirely (both a false-positive source and the
//!   runtime bottleneck on desktop hosts);
//! - **reachability analysis** (`ReachabilityCache`): findings under private
//!   directory trees (`0700`/`0750` homes) are not reachable by other users
//!   and are not reported as exposure;
//! - **mount awareness** (`MountTable`): SUID on `nosuid` mounts and
//!   executables on `noexec`/`ro` mounts are downgraded;
//! - severity comes from the **contextual risk scorer** with per-finding
//!   reasons instead of hardcoded levels;
//! - symlinks are **followed** for permission inspection (`std::fs::metadata`)
//!   — a symlink's own `lrwxrwxrwx` lstat mode is meaningless;
//! - hits are **deduplicated by resolved identity** (device+inode): a
//!   symlink and its target are one binary, counted and scored once, with
//!   the canonical path as the representative;
//! - the whitelist matches **basename AND standard location** — a known
//!   distribution name in an unusual path (`/opt/evil/sudoedit`) is a
//!   finding, not noise;
//! - every section closes its accounting: the aggregate line shows how the
//!   unique-binary count splits into whitelisted / self-owned / private /
//!   downgraded / listed buckets.

use std::collections::{HashMap, HashSet};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::collections::VecDeque;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};

use walkdir::{DirEntry, WalkDir};

use crate::core::gtfobins;
use crate::core::mounts::{unescape_octal, MountTable};
use crate::core::reachability::{render_evidence, Reach, ReachabilityCache};
use crate::core::scoring::{self, RiskScore};
use crate::core::types::{AuditModule, AuditResult, Severity};
use crate::core::utils;

/// Root-level trees that are virtual — never contain auditable files.
const ROOT_SKIP: &[&str] = &["/proc", "/sys", "/dev", "/run", "/snap"];

/// Any walked path containing one of these substrings is pruned (with its
/// whole subtree). Container image layers and caches dominate desktop hosts;
/// the rest are trees where executable metadata can never be a finding.
const PRUNE_SUBSTRINGS: &[&str] = &[
    "/containers/storage",
    "/docker/overlay",
    "/docker/volumes",
    "/.docker",
    "/flatpak",
    "/vagrant",
    "/.cache",
    "/.cargo",
    "/.rustup",
    "/.bun",
    "/.npm",
    "/.yarn",
    "/.nvm",
    "/node_modules",
    "/.git",
    "/lib/python3",
    "/site-packages",
    "/dist-packages",
    "/Trash",
    "/steamapps",
    "/.steam",
    "/usr/share/doc",
    "/usr/share/man",
    "/usr/share/icons",
    "/usr/share/fonts",
    "/usr/share/i18n",
    "/usr/share/zoneinfo",
    "/usr/src",
    "/usr/lib/debug",
    "/target/release",
    "/target/debug",
    "/build-target",
    "target-nightly",
    "/var/lib/docker",
    "/var/lib/containers",
    "/var/lib/lxc",
];

/// Parent prefixes where SUID/SGID binaries are expected; anything else is
/// "unusual location" (linpeas behaviour). `/opt` and `/usr/share` are
/// normal install prefixes for third-party desktop packages (Chrome, Zoom,
/// VS Codium) — their sandbox helpers live there by design, so they are
/// NOT penalized; genuinely planted binaries (in /home, /tmp, /var, …)
/// still are.
pub const EXPECTED_SUID_PARENTS: &[&str] = &[
    "/usr/bin",
    "/usr/sbin",
    "/usr/lib",
    "/usr/libexec",
    "/usr/local/bin",
    "/usr/local/sbin",
    "/usr/local/lib",
    "/opt",
    "/usr/share",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/lib32",
];

/// SUID/SGID basenames that ship with distributions by design — listing them
/// individually is noise (they are still reported as an aggregate count).
const KNOWN_SUID: &[&str] = &[
    "passwd",
    "chfn",
    "chsh",
    "newgrp",
    "gpasswd",
    "chage",
    "expiry",
    "su",
    "sudo",
    "sudoedit",
    "doas",
    "mount",
    "umount",
    "fusermount",
    "fusermount2",
    "fusermount3",
    "crontab",
    "ssh-agent",
    "pkexec",
    "at",
    "newuidmap",
    "newgidmap",
    "sg",
    "wall",
    "write",
    "plocate",
    "mlocate",
    "traceroute",
    "traceroute6",
    "mtr",
    "mtr-packet",
    "arping",
    "dbus-daemon-launch-helper",
    "ssh-keysign",
    "polkit-agent-helper-1",
    "utempter",
    "Xorg.wrap",
    "unix_chkpwd",
    "pam_extrausers_chkpwd",
    "pam_timestamp_check",
    "pppd",
    "staprun",
    "lxc-user-nic",
    "vmware-user-suid-wrapper",
    "vmblock-fuse",
];

/// Capabilities that legitimately ship on ordinary network utilities —
/// listing `cap_net_raw` on `ping` is noise, not signal.
const KNOWN_CAP_BINARIES: &[&str] = &["ping", "ping6", "mtr", "mtr-packet", "arping", "tracepath", "tracepath6"];

/// Hard caps on listed findings so pathological hosts cannot flood the report.
const MAX_LISTED: usize = 60;

pub struct SuidSgidScanner;

/// One file-level discovery during the walk.
#[derive(Debug)]
struct FileHit {
    path: PathBuf,
    uid: u32,
    gid: u32,
    mode: u32,
    suid: bool,
    sgid: bool,
    world_writable: bool,
    unusual: bool,
    executable: bool,
    caps: Option<(u64, u64)>,
    /// Resolved-target identity for deduplication (symlink/hardlink hits).
    dev: u64,
    ino: u64,
    via_symlink: bool,
}

/// A world-writable directory without the sticky bit.
#[derive(Debug)]
struct WwDir {
    path: PathBuf,
    mode: u32,
}

fn basename(path: &Path) -> &str {
    path.file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
}

/// True when the binary is expected to be SUID on distribution installs.
pub fn is_known_suid(name: &str) -> bool {
    KNOWN_SUID.contains(&name)
        || name.ends_with("chrome-sandbox")
        || name.ends_with("chrome_sandbox")
}

/// Component-wise prefix check: `/usr/binx` is NOT under `/usr/bin`.
pub fn is_unusual(path: &Path) -> bool {
    !EXPECTED_SUID_PARENTS
        .iter()
        .any(|parent| path.starts_with(parent))
}

/// Path-level prune check shared by the parallel walker and the serial
/// reference walker.
fn should_prune_path(path: &Path) -> bool {
    if ROOT_SKIP.iter().any(|tree| path == Path::new(tree)) {
        return true;
    }
    let s = path.to_string_lossy();
    PRUNE_SUBSTRINGS.iter().any(|needle| s.contains(needle))
}

/// Listing filter for decoded `security.capability` xattrs: an empty set
/// (`setcap -r` residue) or a permitted-less set (inheritable only — no
/// rights are gained on exec) yields `None`, so nothing `(none)`-shaped
/// reaches the report (triage round 5).
fn caps_for_listing(caps: Option<(u64, u64)>) -> Option<(u64, u64)> {
    caps.filter(|(permitted, _)| *permitted != 0)
}

/// Evidence state for one credential-shaped file (triage round 6, P2-B):
/// existence, size, and readability are reported SEPARATELY — "present"
/// alone is ambiguous, and an unreadable non-empty secret file is exactly
/// the case the auditor cannot dismiss.
pub struct CredFileEvidence {
    pub path: String,
    /// `None` when even `stat()` failed (unreachable through the walker —
    /// the pub helper still handles it).
    pub size: Option<u64>,
    pub readable: bool,
    /// Readable and the inspected prefix has no non-comment content.
    pub only_comments: bool,
}

/// Classify one credential-shaped file: `stat()` for the size, `open()` —
/// not [`utils::read_small`], which rejects large files and would make a
/// big readable file look like a permission failure — for readability, a
/// 64 KiB prefix for the comment-only heuristic.
pub fn classify_credential_file(path: &Path) -> CredFileEvidence {
    let size = fs::metadata(path).ok().map(|m| m.len());
    let readable = fs::File::open(path).is_ok();
    let mut only_comments = false;
    if readable {
        if let Ok(mut f) = fs::File::open(path) {
            use std::io::Read;
            let mut buf = vec![0u8; 64 * 1024];
            let n = f.read(&mut buf).unwrap_or(0);
            let prefix = String::from_utf8_lossy(&buf[..n]);
            only_comments = prefix
                .lines()
                .all(|l| {
                    let l = l.trim();
                    l.is_empty() || l.starts_with('#')
                });
        }
    }
    CredFileEvidence {
        path: path.display().to_string(),
        size,
        readable,
        only_comments,
    }
}

/// Render one credential-file finding line + whether it escalates beyond
/// Info. Size evidence comes straight from `stat()`, which needs no read
/// permission (triage round 6, P2-B).
pub fn render_credential_file(e: &CredFileEvidence) -> (String, bool) {
    if !e.readable {
        return match e.size {
            Some(size) if size > 0 => (
                format!(
                    "{} — present, {size} bytes, non-empty (unreadable — contents unverified)",
                    e.path
                ),
                true,
            ),
            _ => (format!("{} — present, size unverified", e.path), false),
        };
    }
    match e.size {
        Some(0) => (
            format!("{} — present but empty — not a credential leak", e.path),
            false,
        ),
        _ if e.only_comments => (format!("{} — present, only comments", e.path), false),
        _ => (e.path.clone(), true),
    }
}

/// Prune virtual trees (exact root match) and noise/huge subtrees
/// (substring match on the full path). walkdir-based call sites use this;
/// the parallel walker uses [`should_prune_path`] directly.
fn should_prune(entry: &DirEntry) -> bool {
    should_prune_path(&entry.path())
}

/// What one walked directory entry turns into.
enum WalkHit {
    File(FileHit),
    WorldWritableDir(WwDir),
    /// An executable with no findings, counted for the capabilities
    /// section's coverage claim ("checked N executables").
    ExecutableScanned,
}

/// Core of the entry classification, shared by the parallel walker and the
/// serial reference walker. `lmeta` is the entry's own lstat metadata;
/// symlink entries resolve their target inside (broken links → skipped).
fn classify_entry(path: PathBuf, lmeta: std::fs::Metadata, via_symlink: bool) -> Option<WalkHit> {
    let meta = if via_symlink {
        std::fs::metadata(&path).ok()?
    } else {
        lmeta
    };
    let mode = meta.permissions().mode();

    if meta.is_dir() {
        if utils::is_world_writable(&meta) && mode & utils::STICKY == 0 {
            return Some(WalkHit::WorldWritableDir(WwDir { path, mode }));
        }
        return None;
    }
    if !meta.is_file() {
        return None;
    }

    let suid = utils::is_suid(&meta);
    let sgid = utils::is_sgid(&meta);
    let world_writable = utils::is_world_writable(&meta);
    let executable = mode & 0o111 != 0;

    if !suid && !sgid && !executable {
        return None;
    }
    // One xattr syscall per executable — cheap relative to the stat itself.
    let caps = if executable {
        utils::file_capabilities(&path)
    } else {
        None
    };
    // `setcap -r` residue: the xattr exists but the capability set is empty
    // (`org_kde_powerdevil`-style leftovers) — harmless, not a finding.
    // Triage round 5 (P2-B): an INHERITABLE-only set is equally inert for
    // privesc and rendered as `(none)` — only a non-empty *permitted* set
    // (rights the process actually gains on exec) is listed.
    let caps = caps_for_listing(caps);

    if !suid && !sgid && caps.is_none() && !world_writable {
        // Plain executable — counted as scan coverage, not a finding.
        return Some(WalkHit::ExecutableScanned);
    }

    let unusual = is_unusual(&path);
    Some(WalkHit::File(FileHit {
        world_writable,
        unusual,
        uid: meta.uid(),
        gid: meta.gid(),
        caps,
        path,
        mode,
        suid,
        sgid,
        executable,
        dev: meta.dev(),
        ino: meta.ino(),
        via_symlink,
    }))
}

/// Serial reference walker (walkdir) — the v0.2.x implementation, kept as
/// the equivalence oracle for the parallel walker in tests.
#[cfg(test)]
fn classify(entry: Result<DirEntry, walkdir::Error>) -> Option<WalkHit> {
    let entry = entry.ok()?;
    let via_symlink = entry.file_type().is_symlink();
    let meta = if via_symlink {
        std::fs::metadata(entry.path()).ok()?
    } else {
        entry.metadata().ok()?
    };
    let path = entry.into_path();
    classify_entry(path, meta, via_symlink)
}

/// Serial reference walk of one tree (test oracle).
#[cfg(test)]
fn walk_serial(root: &Path) -> (Vec<FileHit>, Vec<WwDir>, usize) {
    let mut files = Vec::new();
    let mut ww = Vec::new();
    let mut exec = 0usize;
    for entry in WalkDir::new(root)
        .follow_links(false)
        .min_depth(1)
        .into_iter()
        .filter_entry(|e| !should_prune(e))
        .filter_map(classify)
    {
        match entry {
            WalkHit::File(f) => files.push(f),
            WalkHit::WorldWritableDir(d) => ww.push(d),
            WalkHit::ExecutableScanned => exec += 1,
        }
    }
    (files, ww, exec)
}

/// Shared work-queue state: directories still queued plus directories
/// currently being processed (`pending` drains to zero exactly when the
/// traversal is done).
struct WalkState {
    queue: VecDeque<PathBuf>,
    pending: usize,
}

/// Parallel directory traversal: a real work-queue walk where every worker
/// runs its own `read_dir`, so stat-heavy tree descent spreads across
/// cores (the dominant cost on VM/overlay filesystems). The previous
/// walkdir + `par_bridge` bridge serialised the descent itself — only the
/// classify step was parallel.
///
/// Semantics are identical to the serial walkdir walk (verified by test):
/// same prune rules, symlinks never descended, permission-denied entries
/// skipped, results order-independent (callers sort afterwards).
fn walk_parallel(root: &Path) -> (Vec<FileHit>, Vec<WwDir>, usize) {
    let workers = std::thread::available_parallelism()
        .map(|n| (n.get() * 3).clamp(8, 32))
        .unwrap_or(8);
    let state = Arc::new(Mutex::new(WalkState {
        queue: VecDeque::from([root.to_path_buf()]),
        pending: 1,
    }));
    let cv = Arc::new(Condvar::new());

    let handles: Vec<_> = (0..workers)
        .map(|_| {
            let state = Arc::clone(&state);
            let cv = Arc::clone(&cv);
            std::thread::spawn(move || {
                let mut hits = Vec::new();
                let mut local_dir: Option<PathBuf> = None;
                loop {
                    let dir = match local_dir.take() {
                        Some(d) => d,
                        None => {
                            let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
                            while st.queue.is_empty() && st.pending > 0 {
                                st = cv.wait(st).unwrap_or_else(|e| e.into_inner());
                            }
                            match st.queue.pop_front() {
                                Some(dir) => dir,
                                None => break, // queue empty and pending 0 - done
                            }
                        }
                    };
                    let mut new_dirs = Vec::new();
                    if let Ok(entries) = fs::read_dir(&dir) {
                        for entry in entries.flatten() {
                            let path = entry.path();
                            if should_prune_path(&path) {
                                continue;
                            }
                            // DirEntry::metadata = lstat (no traversal) —
                            // the same resolution walkdir performed.
                            let Ok(lmeta) = entry.metadata() else {
                                continue;
                            };
                            let via_symlink = lmeta.file_type().is_symlink();
                            if !via_symlink && lmeta.is_dir() {
                                new_dirs.push(path.clone());
                            }
                            if let Some(hit) = classify_entry(path, lmeta, via_symlink) {
                                hits.push(hit);
                            }
                        }
                    }
                    // Keep one subdirectory locally to avoid mutex/condvar round-trips;
                    // push any additional subdirectories for idle workers.
                    if let Some(next) = new_dirs.pop() {
                        local_dir = Some(next);
                        if !new_dirs.is_empty() {
                            let added = new_dirs.len();
                            let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
                            st.pending += added;
                            st.queue.extend(new_dirs);
                            if added > 1 {
                                cv.notify_all();
                            } else {
                                cv.notify_one();
                            }
                        }
                    } else {
                        let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
                        st.pending -= 1;
                        if st.queue.is_empty() && st.pending == 0 {
                            cv.notify_all();
                        }
                    }
                }
                hits
            })
        })
        .collect();

    let mut files = Vec::new();
    let mut ww_dirs = Vec::new();
    let mut exec_scanned = 0usize;
    for handle in handles {
        if let Ok(worker_hits) = handle.join() {
            for hit in worker_hits {
                match hit {
                    WalkHit::File(f) => files.push(f),
                    WalkHit::WorldWritableDir(d) => ww_dirs.push(d),
                    WalkHit::ExecutableScanned => exec_scanned += 1,
                }
            }
        }
    }
    (files, ww_dirs, exec_scanned)
}

impl AuditModule for SuidSgidScanner {
    fn id(&self) -> &'static str {
        "files"
    }

    fn audit(&self) -> Vec<AuditResult> {
        // Parallel walk: a real work-queue traversal — every worker runs
        // its own read_dir, so stat latency (the dominant cost on VM and
        // overlay filesystems) spreads across cores. The old walkdir +
        // par_bridge serialised the directory descent itself.
        // Run secondary directory-tree checks concurrently with the full
        // `/` walk so they overlap with walk_parallel rather than adding tail latency.
        let ((mut files, mut ww_dirs, exec_scanned), sec_results) = std::thread::scope(|s| {
            let h_svc = s.spawn(|| self.check_writable_service_files());
            let h_bak = s.spawn(|| self.check_backup_files());
            let h_int = s.spawn(|| self.check_interesting_files());
            let h_etc = s.spawn(|| self.check_recent_etc());
            let walk = walk_parallel(Path::new("/"));
            let sec = (
                h_svc.join().unwrap_or_else(|_| self.check_writable_service_files()),
                h_bak.join().unwrap_or_else(|_| self.check_backup_files()),
                h_int.join().unwrap_or_else(|_| self.check_interesting_files()),
                h_etc.join().unwrap_or_else(|_| self.check_recent_etc()),
            );
            (walk, sec)
        });
        files.sort_by(|a, b| a.path.cmp(&b.path));
        ww_dirs.sort_by(|a, b| a.path.cmp(&b.path));

        // Deduplicate by resolved identity: a symlink and its target (or
        // two hardlinks) are the SAME binary — count and score it once.
        // Representative preference: the canonical (non-symlink) path,
        // then the lexicographically smallest.
        let mut best: HashMap<(u64, u64), usize> = HashMap::new();
        for (index, hit) in files.iter().enumerate() {
            let key = (hit.dev, hit.ino);
            let replace = match best.get(&key) {
                None => true,
                Some(&current) => {
                    (hit.via_symlink, &hit.path)
                        < (files[current].via_symlink, &files[current].path)
                }
            };
            if replace {
                best.insert(key, index);
            }
        }
        let kept: HashSet<usize> = best.values().copied().collect();
        let mut scan_index = 0usize;
        files.retain(|_| {
            let keep = kept.contains(&scan_index);
            scan_index += 1;
            keep
        });

        // One shared reachability cache for all report passes: the walk
        // visits siblings in bulk, so the ancestor chains warm up fast.
        let mounts = MountTable::global();
        let mut cache = ReachabilityCache::new();
        vec![
            self.report_suid_sgid(&files, mounts, &mut cache),
            self.report_capabilities(&files, exec_scanned, mounts, &mut cache),
            self.report_world_writable_executables(&files, mounts, &mut cache),
            self.report_world_writable_dirs(&ww_dirs, &mut cache),
            self.report_fstab(),
            self.check_etc_write_access(),
            self.check_ld_so_preload(),
            sec_results.0,
            sec_results.1,
            sec_results.2,
            sec_results.3,
            self.check_mounts_overview(),
        ]
    }
}

impl SuidSgidScanner {
    fn report_suid_sgid(
        &self,
        files: &[FileHit],
        mounts: &MountTable,
        cache: &mut ReachabilityCache,
    ) -> AuditResult {
        let mut res = AuditResult::new("SUID/SGID", "SUID/SGID binaries on local filesystems");

        let suid_flags = files.iter().filter(|f| f.suid).count();
        let sgid_flags = files.iter().filter(|f| f.sgid).count();
        let unique = files.iter().filter(|f| f.suid || f.sgid).count();
        if unique == 0 {
            res.push("no SUID/SGID binaries found".to_string());
            return res;
        }

        let mut whitelisted = 0usize;
        let mut self_owned = 0usize;
        let mut actionable: Vec<&FileHit> = Vec::new();
        for hit in files {
            if hit.suid || hit.sgid {
                // Whitelist = standard name AND standard location AND NOT
                // world-writable. A world-writable SUID binary is always critical.
                if is_known_suid(basename(&hit.path)) && !hit.unusual && !hit.world_writable {
                    whitelisted += 1;
                } else if hit.uid == utils::euid() {
                    self_owned += 1;
                } else {
                    actionable.push(hit);
                }
            }
        }

        // Accounting header: the unique count must split cleanly into the
        // buckets below — a mismatch is printed, never hidden.
        res.push(format!(
            "{suid_flags} SUID / {sgid_flags} SGID flags across {unique} unique binaries: \
             {whitelisted} standard-whitelisted, {self_owned} owned by the current user"
        ));

        let mut unreachable = 0usize;
        let mut info_rated = 0usize;
        let mut listed = 0usize;
        let mut truncated = 0usize;
        let mut unreachable_evidence: Option<(PathBuf, u32)> = None;
        let mut info_examples: Vec<String> = Vec::new();
        for hit in &actionable {
            let (reach, evidence) = cache.exposure_class(&hit.path);
            if reach == Reach::Private {
                unreachable += 1;
                if unreachable_evidence.is_none() {
                    unreachable_evidence = evidence;
                }
                continue;
            }

            let score = score_privileged(hit, mounts);
            let bin_name = basename(&hit.path);
            let gtfo_suid = if hit.suid {
                gtfobins::find_function(bin_name, gtfobins::GtfobinContext::Suid)
                    .zip(gtfobins::find(bin_name))
            } else {
                None
            };
            let severity = if gtfo_suid.is_some() {
                Severity::Critical
            } else {
                score.severity()
            };
            res.raise(severity);

            if severity < Severity::Medium {
                // nosuid/noexec/readonly (or genuinely low-risk) context —
                // aggregated with a named example, not hidden.
                info_rated += 1;
                if info_examples.len() < 2 {
                    let flags = mounts.flags_for(&hit.path).join("+");
                    info_examples.push(if flags.is_empty() {
                        hit.path.display().to_string()
                    } else {
                        format!("{} ({flags})", hit.path.display())
                    });
                }
                continue;
            }
            if listed >= MAX_LISTED {
                truncated += 1;
                continue;
            }
            listed += 1;
            let mut tags = format!(" [{}]", score.summary());
            if let Some(hint) = gtfobins::gtfo_hint(bin_name) {
                tags.push_str(&format!(" [GTFOBins: {hint}]"));
            }
            let mut entry_line = format!(
                "{} uid={} gid={} {}{}",
                utils::mode_string(hit.mode),
                hit.uid,
                hit.gid,
                hit.path.display(),
                tags
            );
            if let Some((func, entry)) = gtfo_suid {
                entry_line.push_str(&format!(
                    "\n    → technique: {}\n    → reference: {}",
                    func.code.replace('\n', "\n      "),
                    entry.reference
                ));
            }
            res.push(entry_line);
        }

        let accounted = whitelisted + self_owned + unreachable + info_rated + listed + truncated;
        if accounted != unique {
            res.push(format!(
                "(accounting gap: {} binaries unclassified — inspect --json)",
                unique - accounted
            ));
        }
        if unreachable > 0 {
            let evidence = render_evidence(&unreachable_evidence);
            res.push(format!(
                "{unreachable} non-standard binaries live in private trees{evidence} — not listed"
            ));
        }
        if info_rated > 0 {
            res.push(format!(
                "{info_rated} binaries rated Info by risk scoring — not listed (e.g. {})",
                info_examples.join(", ")
            ));
        }
        if truncated > 0 {
            res.push(format!("({truncated} more entries truncated)"));
        }
        res
    }

    fn report_capabilities(
        &self,
        files: &[FileHit],
        exec_scanned: usize,
        mounts: &MountTable,
        cache: &mut ReachabilityCache,
    ) -> AuditResult {
        let mut res = AuditResult::new("Files", "File capabilities (security.capability xattrs)");

        // Triage round 6 (P3-A): coverage evidence up front — the scanned
        // population belongs next to the count found, in every outcome.
        // (The empty case keeps its own "checked N executables" line.)
        let with_caps = files.iter().filter(|f| f.caps.is_some()).count();
        let whitelisted_named: Vec<String> = files
            .iter()
            .filter(|f| {
                matches!(f.caps, Some((p, _)) if {
                    utils::DANGEROUS_CAP_BITS
                        .iter()
                        .copied()
                        .all(|bit| p & (1u64 << bit) == 0)
                }) && KNOWN_CAP_BINARIES.contains(&basename(&f.path))
                    && !f.unusual
            })
            .map(|f| f.path.display().to_string())
            .collect();
        if with_caps > 0 {
            res.push(format!(
                "{with_caps} binaries with capabilities, {} benign whitelisted (checked {exec_scanned} executables)",
                whitelisted_named.len()
            ));
        }

        let mut standard_tools = 0usize;
        let mut standard_tool_paths: Vec<String> = Vec::new();
        let mut skipped_private = 0usize;
        let mut listed = 0usize;
        let mut private_evidence: Option<(PathBuf, u32)> = None;
        for hit in files {
            let Some((permitted, _)) = hit.caps else {
                continue;
            };
            let dangerous: Vec<u32> = utils::DANGEROUS_CAP_BITS
                .iter()
                .copied()
                .filter(|bit| permitted & (1u64 << bit) != 0)
                .collect();
            let only_benign = dangerous.is_empty();
            let name = basename(&hit.path);

            if only_benign && KNOWN_CAP_BINARIES.contains(&name) && !hit.unusual {
                standard_tools += 1;
                // Triage round 6 (P3-B): keep the paths so the whitelist
                // can be verified, not just counted.
                standard_tool_paths.push(hit.path.display().to_string());
                continue;
            }

            let (reach, evidence) = cache.exposure_class(&hit.path);
            if reach == Reach::Private {
                skipped_private += 1;
                if private_evidence.is_none() {
                    private_evidence = evidence;
                }
                continue;
            }
            let group_tag = if reach == Reach::GroupShared {
                evidence
                    .as_ref()
                    .map(|(anc, mode)| {
                        format!(
                            " [group-shared via {}, mode {}]",
                            anc.display(),
                            utils::mode_string(*mode)
                        )
                    })
                    .unwrap_or_default()
            } else {
                String::new()
            };

            let mut score = RiskScore::new();
            if only_benign {
                score.add(scoring::CAPS_BENIGN_BASE, "benign-capabilities");
            } else {
                score.add(scoring::CAPS_DANGEROUS_BASE, "dangerous-capabilities");
                if hit.uid != 0 {
                    // The xattr is root-owned by kernel design — file uid 0
                    // is NOT a signal; a non-root owner is the anomaly.
                    score.add(scoring::CAPS_NON_ROOT_BASE, "non-root-owner");
                }
            }
            // Distro-package capabilities are by-design (wireshark-common's
            // dumpcap, KDE helpers) — only unpackaged ones are interesting.
            let owner_tag = match utils::dpkg_file_owners()
                .get(&hit.path.display().to_string())
            {
                Some(pkg) => {
                    score.add(scoring::PACKAGE_PROVIDED_PENALTY, "distro-package-provided");
                    format!(" [distro package: {pkg}]")
                }
                None => String::new(),
            };
            // Capabilities do not care about nosuid, but noexec still blocks
            // executing the binary at all.
            if mounts.has_flag(&hit.path, "noexec") {
                score.add(scoring::NOEXEC_PENALTY, "noexec-mount");
            }
            let gtfo_caps = if !dangerous.is_empty() {
                gtfobins::find_function(name, gtfobins::GtfobinContext::Capabilities)
                    .zip(gtfobins::find(name))
            } else {
                None
            };
            if gtfo_caps.is_some() {
                res.raise(Severity::Critical);
            } else {
                res.raise(score.severity());
            }

            if listed >= MAX_LISTED {
                continue;
            }
            listed += 1;
            let mut line = format!(
                "{} uid={} {} — {} [{}]{}{}",
                utils::mode_string(hit.mode),
                hit.uid,
                hit.path.display(),
                utils::render_caps(permitted),
                score.summary(),
                owner_tag,
                group_tag
            );
            if !dangerous.is_empty() {
                let names: Vec<&str> = dangerous
                    .iter()
                    .filter_map(|bit| utils::CAP_NAMES.get(*bit as usize).copied())
                    .collect();
                line.push_str(&format!(" — dangerous: {}", names.join(",")));
            }
            if let Some((func, entry)) = gtfo_caps {
                line.push_str(&format!(
                    "\n    → technique: {}\n    → reference: {}",
                    func.code.replace('\n', "\n      "),
                    entry.reference
                ));
            }
            res.push(line);
        }

        if standard_tools > 0 {
            // Triage round 6 (P3-B, option a): name the tools — a bare
            // count cannot be verified by the user.
            let mut shown = standard_tool_paths.clone();
            let extra = shown.len().saturating_sub(8);
            shown.truncate(8);
            let more = if extra > 0 {
                format!(", +{extra} more")
            } else {
                String::new()
            };
            res.push(format!(
                "{}{more} — benign caps (whitelisted)",
                shown.join(", ")
            ));
        }
        if skipped_private > 0 {
            let evidence = render_evidence(&private_evidence);
            res.push(format!(
                "{skipped_private} capability-carrying executables in private trees{evidence} — not listed"
            ));
        }
        if listed == 0 && standard_tools == 0 {
            res.push(format!(
                "no executables with file capabilities found (checked {exec_scanned} executables)"
            ));
        }
        res
    }

    fn report_world_writable_executables(
        &self,
        files: &[FileHit],
        mounts: &MountTable,
        cache: &mut ReachabilityCache,
    ) -> AuditResult {
        let mut res = AuditResult::new("Files", "World-writable executables");
        let mut listed = 0usize;
        let mut unreachable = 0usize;
        let mut inert = 0usize;
        let mut data_files = 0usize;
        let mut unreachable_evidence: Option<(PathBuf, u32)> = None;
        for hit in files.iter().filter(|f| f.world_writable && f.executable && !f.suid && !f.sgid) {
            // Mode bits misfire on 0777 data files (archives, images) —
            // sniff the magic bytes so archives never pose as executables.
            if !is_probably_executable(&hit.path) {
                data_files += 1;
                continue;
            }
            let (reach, evidence) = cache.exposure_class(&hit.path);
            if reach == Reach::Private {
                unreachable += 1;
                if unreachable_evidence.is_none() {
                    unreachable_evidence = evidence;
                }
                continue;
            }
            let flags = mounts.flags_for(&hit.path);
            if flags.contains(&"noexec") || flags.contains(&"ro") {
                // The write bit is inert: noexec cannot run it, ro cannot
                // write to it through this mount. Check BEFORE raising severity.
                inert += 1;
                res.raise(Severity::Info);
                continue;
            }
            let group_tag = if reach == Reach::GroupShared {
                res.raise(Severity::Medium);
                evidence
                    .as_ref()
                    .map(|(anc, mode)| {
                        format!(
                            " [group-shared via {}, mode {}]",
                            anc.display(),
                            utils::mode_string(*mode)
                        )
                    })
                    .unwrap_or_default()
            } else {
                res.raise(Severity::High);
                String::new()
            };
            if listed >= MAX_LISTED {
                continue;
            }
            listed += 1;
            res.push(format!(
                "{} uid={} {}{}",
                utils::mode_string(hit.mode),
                hit.uid,
                hit.path.display(),
                group_tag
            ));
        }
        if data_files > 0 {
            res.push(format!(
                "{data_files} data file(s) carry exec mode bits but are not executables (magic-byte check) — not listed"
            ));
        }
        if unreachable > 0 {
            let evidence = render_evidence(&unreachable_evidence);
            res.push(format!(
                "{unreachable} world-writable executables in private trees{evidence} — not listed"
            ));
        }
        if inert > 0 {
            res.push(format!(
                "{inert} world-writable executables on noexec/readonly mounts (inert) — downgraded to Info"
            ));
        }
        if listed == 0 && unreachable == 0 && inert == 0 {
            res.push("no world-writable executables found".to_string());
        }
        res
    }

    fn report_world_writable_dirs(&self, dirs: &[WwDir], cache: &mut ReachabilityCache) -> AuditResult {
        let mut res = AuditResult::new(
            "Files",
            "World-writable directories without sticky bit",
        );
        let mut listed = 0usize;
        let mut unreachable = 0usize;
        let mut unreachable_evidence: Option<(PathBuf, u32)> = None;
        for dir in dirs {
            let (reach, evidence) = cache.exposure_class(&dir.path);
            match reach {
                Reach::Private => {
                    unreachable += 1;
                    if unreachable_evidence.is_none() {
                        unreachable_evidence = evidence;
                    }
                    continue;
                }
                Reach::GroupShared => {
                    res.raise(Severity::Medium);
                    if listed >= MAX_LISTED {
                        continue;
                    }
                    listed += 1;
                    let tag = evidence
                        .as_ref()
                        .map(|(anc, mode)| {
                            format!(
                                " [group-shared via {}, mode {}]",
                                anc.display(),
                                utils::mode_string(*mode)
                            )
                        })
                        .unwrap_or_default();
                    res.push(format!(
                        "{} ({}) — writable by a shared group{tag}",
                        dir.path.display(),
                        utils::mode_string(dir.mode)
                    ));
                }
                Reach::Public => {
                    res.raise(Severity::High);
                    if listed >= MAX_LISTED {
                        continue;
                    }
                    listed += 1;
                    res.push(format!(
                        "{} ({}) — files can be swapped by any user",
                        dir.path.display(),
                        utils::mode_string(dir.mode)
                    ));
                }
            }
        }
        if unreachable > 0 {
            let evidence = render_evidence(&unreachable_evidence);
            res.push(format!(
                "{unreachable} world-writable directories in private trees{evidence} — not listed"
            ));
        }
        if listed == 0 && unreachable == 0 {
            res.push("no world-writable directories without sticky bit".to_string());
        }
        res
    }

    /// /etc/fstab: `no_root_squash` on NFS mounts and `credentials=` files
    /// are the two options linpeas-classic escalates.
    fn report_fstab(&self) -> AuditResult {
        let mut res = AuditResult::new("Files", "Mounted filesystem options (/etc/fstab)");
        match utils::for_each_line(Path::new("/etc/fstab"), |line| {
            if let Some((severity, finding)) = fstab_line_finding(line) {
                res.push(finding);
                res.raise(severity);
            }
        }) {
            Ok(()) => {
                if res.findings.is_empty() {
                    res.push("no risky mount options found".to_string());
                }
            }
            Err(err) => {
                res.skip_reason = Some(err.skip_reason());
            }
        }
        res
    }

    /// Writable-by-the-auditor /etc security files — the linpeas classic
    /// "Can I write to /etc/passwd". Judged against the auditor's euid and
    /// supplementary groups; world-writable is critical regardless.
    fn check_etc_write_access(&self) -> AuditResult {
        let mut res = AuditResult::new("Files", "Writable /etc security files");
        let euid = utils::euid();
        let groups = utils::process_groups();
        const TARGETS: &[&str] = &[
            "/etc/passwd",
            "/etc/group",
            "/etc/shadow",
            "/etc/gshadow",
            "/etc/sudoers",
            "/etc/sudoers.d",
            "/etc/nsswitch.conf",
            "/etc/crontab",
            "/etc/hosts",
            "/etc/fstab",
        ];
        let mut writable = 0usize;
        let mut checked = 0usize;
        for target in TARGETS {
            let Ok(meta) = utils::follow_metadata(Path::new(target)) else {
                continue;
            };
            checked += 1;
            let mode = meta.permissions().mode();
            let owner = utils::auditor_owner_writable(mode, meta.uid(), euid);
            let group = utils::auditor_group_writable(mode, meta.gid(), &groups, euid);
            if utils::is_world_writable(&meta) || owner || group {
                let why = if utils::is_world_writable(&meta) {
                    "world-writable"
                } else if owner {
                    "writable by the auditor (owner)"
                } else {
                    "writable by the auditor's group"
                };
                res.push(format!(
                    "{target} is {why} ({}) — account/schedule tampering possible",
                    utils::mode_string(mode)
                ));
                res.raise(Severity::Critical);
                writable += 1;
            }
        }
        if writable == 0 {
            res.push(format!(
                "{checked} /etc security files checked — none writable by the auditor (good)"
            ));
        }
        res
    }

    /// /etc/ld.so.preload — every listed shared object loads into every
    /// newly spawned process. Existence alone is notable; writability is
    /// the escalation.
    fn check_ld_so_preload(&self) -> AuditResult {
        let mut res = AuditResult::new("Files", "Preload hooks (/etc/ld.so.preload)");
        let path = Path::new("/etc/ld.so.preload");
        let meta = match utils::follow_metadata(path) {
            Ok(meta) => meta,
            Err(_) => {
                res.push("no /etc/ld.so.preload (default)".to_string());
                return res;
            }
        };
        if !meta.is_file() {
            res.push("not a regular file — unusual layout".to_string());
            res.raise(Severity::Low);
            return res;
        }

        let mut flagged_writable = false;
        let mode = meta.permissions().mode();
        if utils::is_world_writable(&meta)
            || utils::auditor_owner_writable(mode, meta.uid(), utils::euid())
            || utils::auditor_group_writable(mode, meta.gid(), &utils::process_groups(), utils::euid())
        {
            res.push(format!(
                "/etc/ld.so.preload is writable by the auditor ({}) — shared-object injection into every new process",
                utils::mode_string(mode)
            ));
            res.raise(Severity::Critical);
            flagged_writable = true;
        }

        let mut entries = 0usize;
        match utils::for_each_line(path, |line| {
            let line = line.trim();
            if !line.is_empty() && !line.starts_with('#') {
                entries += 1;
                res.push(format!("preloaded library: {line}"));
            }
        }) {
            Ok(()) => {
                if entries == 0 && !flagged_writable {
                    res.push("file exists but is empty — inert".to_string());
                    res.raise(Severity::Low);
                }
            }
            Err(err) => {
                if res.findings.is_empty() {
                    res.skip_reason = Some(err.skip_reason());
                }
            }
        }
        res
    }

    /// Writable systemd unit/timer/socket/path files and udev rules — root
    /// executes (or regenerates) them, so write access is persistent root.
    fn check_writable_service_files(&self) -> AuditResult {
        let mut res = AuditResult::new("Files", "Writable systemd units & udev rules");
        let euid = utils::euid();
        let groups = utils::process_groups();
        const ROOTS: &[&str] = &[
            "/etc/systemd/system",
            "/usr/lib/systemd/system",
            "/etc/udev/rules.d",
            "/usr/lib/udev/rules.d",
        ];
        let mut scanned = 0usize;
        let mut flagged = 0usize;

        'roots: for root in ROOTS {
            for entry in WalkDir::new(root)
                .follow_links(false)
                .sort_by_file_name()
                .max_depth(2)
                .into_iter()
                .filter_map(|e| e.ok())
            {
                let Ok(lmeta) = utils::symlink_metadata(entry.path()) else {
                    continue;
                };
                if lmeta.file_type().is_symlink() {
                    // Symlinked unit entries are judged when their real
                    // target is walked — no duplicate flags.
                    continue;
                }
                if lmeta.is_dir() {
                    // Check writable systemd unit/drop-in directories themselves
                    // (e.g. /etc/systemd/system or *.service.d/) where drop-in
                    // overrides could be planted.
                    if *root == "/etc/systemd/system" {
                        let mode = lmeta.permissions().mode();
                        let owner = utils::auditor_owner_writable(mode, lmeta.uid(), euid);
                        let group = utils::auditor_group_writable(mode, lmeta.gid(), &groups, euid);
                        if utils::is_world_writable(&lmeta) || owner || group {
                            res.push(format!(
                                "{} directory is writable by the auditor ({}) — systemd drop-in overrides can be added",
                                entry.path().display(),
                                utils::mode_string(mode)
                            ));
                            res.raise(Severity::High);
                            flagged += 1;
                            if flagged >= MAX_LISTED {
                                break 'roots;
                            }
                        }
                    }
                    continue;
                }
                if !lmeta.is_file() {
                    continue;
                }
                scanned += 1;
                let mode = lmeta.permissions().mode();
                let owner = utils::auditor_owner_writable(mode, lmeta.uid(), euid);
                let group = utils::auditor_group_writable(mode, lmeta.gid(), &groups, euid);
                if utils::is_world_writable(&lmeta) || owner || group {
                    let why = if utils::is_world_writable(&lmeta) {
                        "world-writable"
                    } else if owner {
                        "writable by the auditor (owner)"
                    } else {
                        "writable by the auditor's group"
                    };
                    res.push(format!(
                        "{} is {why} ({}) — root executes unit files",
                        entry.path().display(),
                        utils::mode_string(mode)
                    ));
                    res.raise(Severity::High);
                    flagged += 1;
                    if flagged >= MAX_LISTED {
                        break 'roots;
                    }
                }
                // For custom /etc/systemd/system units and drop-ins, also verify
                // that ExecStart / EnvironmentFile targets are not writable.
                if *root == "/etc/systemd/system"
                    && matches!(
                        entry.path().extension().and_then(|e| e.to_str()),
                        Some("service" | "conf")
                    )
                {
                    if let Ok(content) = utils::read_small(entry.path(), 65_536) {
                        for target in extract_systemd_target_paths(&content) {
                            let Ok(tmeta) = utils::follow_metadata(&target) else {
                                continue;
                            };
                            let tmode = tmeta.permissions().mode();
                            let towner = utils::auditor_owner_writable(tmode, tmeta.uid(), euid);
                            let tgroup = utils::auditor_group_writable(tmode, tmeta.gid(), &groups, euid);
                            if utils::is_world_writable(&tmeta) || towner || tgroup {
                                res.push(format!(
                                    "{} references writable target {} ({})",
                                    entry.path().display(),
                                    target.display(),
                                    utils::mode_string(tmode)
                                ));
                                res.raise(Severity::High);
                                flagged += 1;
                                if flagged >= MAX_LISTED {
                                    break 'roots;
                                }
                            }
                        }
                    }
                }
            }
        }

        if flagged == 0 {
            res.push(format!(
                "{scanned} unit/rule files inspected — none writable by the auditor"
            ));
        }
        res
    }

    /// Backup/editor artifacts (`*.bak`, `*.old`, `*.save`, `*.swp`,
    /// `*.orig`, `*~`) in curated trees — filename sweep only; content
    /// analysis stays in secrets.rs. Backups of shadow/sudoers-class files
    /// are raised.
    fn check_backup_files(&self) -> AuditResult {
        let mut res = AuditResult::new(
            "Files",
            "Backup/editor artifacts (*.bak, *.old, *.swp, *~)",
        );
        const SUFFIXES: &[&str] = &[".bak", ".old", ".save", ".swp", ".orig", ".backup"];
        const SENSITIVE_MARKERS: &[&str] = &["shadow", "sudoers", "gshadow"];

        let mut homes: Vec<PathBuf> = Vec::new();
        if let Ok(entries) = utils::read_passwd_entries() {
            for entry in entries.iter().filter(|e| utils::has_login_shell(&e.shell)) {
                homes.push(PathBuf::from(&entry.home));
            }
        }
        let mut roots: Vec<(PathBuf, usize)> = vec![
            (PathBuf::from("/etc"), 3usize),
            (PathBuf::from("/var"), 2),
            (PathBuf::from("/opt"), 3),
            (PathBuf::from("/srv"), 3),
        ];
        roots.extend(homes.into_iter().map(|home| (home, 2usize)));

        let mut scanned = 0usize;
        let mut listed = 0usize;
        let mut hidden = 0usize;
        for (root, depth) in &roots {
            for entry in WalkDir::new(root)
                .follow_links(false)
                .sort_by_file_name()
                .max_depth(*depth)
                .into_iter()
                .filter_entry(|e| !should_prune(e))
                .filter_map(|e| e.ok())
            {
                let Ok(lmeta) = utils::symlink_metadata(entry.path()) else {
                    continue;
                };
                if lmeta.is_dir() {
                    continue;
                }
                let Some(name) = entry.path().file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                let lower = name.to_lowercase();
                let is_backup =
                    name.ends_with('~') || SUFFIXES.iter().any(|s| lower.ends_with(s));
                if !is_backup {
                    continue;
                }
                scanned += 1;
                if SENSITIVE_MARKERS.iter().any(|m| lower.contains(m)) {
                    res.push(format!(
                        "{} — backup of an account/sudoers file",
                        entry.path().display()
                    ));
                    res.raise(Severity::Medium);
                    listed += 1;
                } else if listed < MAX_LISTED {
                    listed += 1;
                    res.push(entry.path().display().to_string());
                } else {
                    hidden += 1;
                }
            }
        }

        if scanned == 0 {
            res.push("no backup artifacts found in the scanned trees".to_string());
        } else if hidden > 0 {
            res.push(format!("({hidden} more backup artifacts truncated)"));
        }
        res
    }

    /// Interesting credential-shaped file names outside home directories
    /// (homes are covered by secrets.rs). Inventory listing, capped —
    /// content analysis is the secrets module's job. Canonical account
    /// files and the PAM/security subtrees are excluded: their names match
    /// the markers but they are standard system files.
    fn check_interesting_files(&self) -> AuditResult {
        let mut res = AuditResult::new("Files", "Interesting credential file names");
        const NAME_MARKERS: &[&str] = &[
            "password",
            "passwd",
            "credential",
            "secret",
            "htpasswd",
            "id_rsa",
            "id_dsa",
            "id_ed25519",
            "authorized_keys",
        ];
        /// Code/doc extensions that make a credential-shaped name noise
        /// (`password_strength.py`, `secret_test.c`).
        const NOISE_EXTENSIONS: &[&str] = &[
            ".so", ".log", ".h", ".c", ".cpp", ".py", ".js", ".ts", ".go", ".rs", ".md", ".txt",
            ".html", ".mo", ".gz",
        ];
        /// Canonical account-file names — always standard, never a finding.
        const NOISE_NAMES: &[&str] = &[
            "passwd",
            "passwd-",
            "shadow",
            "shadow-",
            "gshadow",
            "gshadow-",
            "opasswd",
            "chpasswd",
            "common-password",
            "common-auth",
            "credentials.conf",
        ];
        /// Standard subtrees where the marker names are system files.
        const NOISE_DIRS: &[&str] = &["/etc/pam.d", "/etc/security"];

        let roots: [(PathBuf, usize); 5] = [
            (PathBuf::from("/etc"), 2usize),
            (PathBuf::from("/opt"), 3),
            (PathBuf::from("/srv"), 3),
            (PathBuf::from("/var"), 2),
            (PathBuf::from("/usr/local"), 3),
        ];
        let mut scanned = 0usize;
        let mut listed = 0usize;
        let mut hidden = 0usize;
        let mut escalated = false;

        for (root, depth) in &roots {
            for entry in WalkDir::new(root)
                .follow_links(false)
                .sort_by_file_name()
                .max_depth(*depth)
                .into_iter()
                .filter_entry(|e| !should_prune(e))
                .filter_map(|e| e.ok())
            {
                let Ok(lmeta) = utils::symlink_metadata(entry.path()) else {
                    continue;
                };
                if !lmeta.is_file() {
                    continue;
                }
                let path_str = entry.path().to_string_lossy();
                if NOISE_DIRS.iter().any(|dir| path_str.starts_with(*dir))
                    || is_excluded_from_credential_detection(entry.path())
                {
                    continue;
                }
                let Some(name) = entry.path().file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                let lower = name.to_lowercase();
                if NOISE_NAMES.contains(&lower.as_str()) {
                    continue;
                }
                if !NAME_MARKERS.iter().any(|m| lower.contains(m)) {
                    continue;
                }
                if NOISE_EXTENSIONS
                    .iter()
                    .any(|ext| lower.ends_with(ext))
                {
                    continue;
                }
                scanned += 1;
                // Triage round 6 (P2-B): bare names are ambiguous evidence.
                // Empty → Info, comment-only → Info, unreadable non-empty →
                // Medium with the byte count (stat needs no read access).
                let evidence = classify_credential_file(entry.path());
                let (line, escalate) = render_credential_file(&evidence);
                if escalate {
                    escalated = true;
                    res.raise(Severity::Medium);
                }
                if listed < MAX_LISTED {
                    listed += 1;
                    res.push(line);
                } else {
                    hidden += 1;
                }
            }
        }

        if scanned == 0 {
            res.push("no credential-shaped file names outside homes".to_string());
        } else if hidden > 0 {
            res.push(format!("({hidden} more truncated)"));
        }
        if escalated {
            res.title = "Interesting credential file names (non-empty)".to_string();
        }
        res
    }

    /// /etc files modified within the last 7 days — a tampering indicator
    /// that is cheap to compute and aggregate (capped listing).
    fn check_recent_etc(&self) -> AuditResult {
        let mut res = AuditResult::new("Files", "Recently modified /etc files (≤7 days)");
        const WINDOW: std::time::Duration = std::time::Duration::from_secs(7 * 86_400);
        let mut recent = 0usize;
        let mut listed = 0usize;
        let mut hidden = 0usize;
        let now_sys = std::time::SystemTime::now();
        for entry in WalkDir::new("/etc")
            .follow_links(false)
            .sort_by_file_name()
            .max_depth(2)
            .into_iter()
            .filter_map(|e| e.ok())
        {
            let Ok(lmeta) = utils::symlink_metadata(entry.path()) else {
                continue;
            };
            if !lmeta.is_file() {
                continue;
            }
            let Ok(modified) = lmeta.modified() else {
                continue;
            };
            let Ok(age) = now_sys.duration_since(modified) else {
                continue; // future mtime — clock skew, not a finding here
            };
            if age > WINDOW {
                continue;
            }
            recent += 1;
            if listed < 20 {
                listed += 1;
                res.push(entry.path().display().to_string());
            } else {
                hidden += 1;
            }
        }

        if recent == 0 {
            res.push("no /etc files modified within the last 7 days".to_string());
        } else if hidden > 0 {
            res.push(format!("({hidden} more recent files truncated)"));
        }
        res
    }

    /// Active real-filesystem mounts — the `mount` listing linpeas prints,
    /// restricted to block/network filesystems (proc/sysfs/cgroup noise out).
    fn check_mounts_overview(&self) -> AuditResult {
        let mut res = AuditResult::new("Files", "Active mounts (/proc/mounts)");
        const REAL_FS: &[&str] = &[
            "ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs", "ntfs", "ntfs3", "vfat",
            "exfat", "nfs", "nfs4", "cifs", "smbfs", "fuseblk", "sshfs", "9p",
        ];
        let mut listed = 0usize;
        match utils::for_each_line(Path::new("/proc/mounts"), |line| {
            let mut fields = line.split_whitespace();
            let (Some(device), Some(mount_point), Some(fstype)) =
                (fields.next(), fields.next(), fields.next())
            else {
                return;
            };
            let options = fields.next().unwrap_or("");
            if REAL_FS.contains(&fstype) {
                listed += 1;
                res.push(format!(
                    "{} on {} ({fstype}, {options})",
                    unescape_octal(device),
                    unescape_octal(mount_point)
                ));
            }
        }) {
            Ok(()) => {
                if listed == 0 {
                    res.push("no real filesystems mounted (tmpfs-only host?)".to_string());
                }
            }
            Err(err) => {
                res.skip_reason = Some(err.skip_reason());
            }
        }
        res
    }
}

/// Zero-fork executable sniffing: ELF magic or `#!` shebang in the first
/// bytes. Mode bits alone misfire on 0777 data files (archives, images).
/// Unreadable targets stay "probably executable" — findings are never
/// hidden behind a read failure.
fn is_probably_executable(path: &Path) -> bool {
    use std::io::Read;
    let Ok(mut file) = std::fs::File::open(path) else {
        return true;
    };
    let mut head = [0u8; 4];
    let mut filled = 0usize;
    while filled < head.len() {
        match file.read(&mut head[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(_) => return true,
        }
    }
    head[..filled].starts_with(b"\x7fELF") || head[..filled].starts_with(b"#!")
}

/// Contextual risk score for one SUID/SGID binary (weights from the
/// scoring module; reasons surface in the finding line).
fn score_privileged(hit: &FileHit, mounts: &MountTable) -> RiskScore {
    let mut score = RiskScore::new();
    if hit.suid {
        if hit.uid == 0 {
            score.add(scoring::ROOT_SUID_BASE, "suid-root");
        } else {
            score.add(scoring::NON_ROOT_SUID_BASE, "suid-non-root");
        }
        if scoring::is_gtfo_bin(basename(&hit.path)) {
            score.add(scoring::GTFOBINS_BONUS, "gtfobins");
        }
    } else if hit.sgid {
        if hit.gid == 0 {
            score.add(scoring::ROOT_SGID_BASE, "sgid-root");
        } else {
            score.add(scoring::NON_ROOT_SGID_BASE, "sgid-foreign-group");
        }
        if scoring::is_gtfo_bin(basename(&hit.path)) {
            score.add(scoring::GTFOBINS_SGID_BONUS, "gtfobins");
        }
    }
    if hit.unusual {
        score.add(scoring::UNUSUAL_PATH_BONUS, "unusual-location");
    }
    if hit.world_writable {
        score.add(scoring::WORLD_WRITABLE_BONUS, "world-writable");
    }
    for flag in mounts.flags_for(&hit.path) {
        match flag {
            "nosuid" => {
                score.add(scoring::NOSUID_PENALTY, "nosuid-mount");
            }
            "noexec" => {
                score.add(scoring::NOEXEC_PENALTY, "noexec-mount");
            }
            "ro" => {
                score.add(scoring::READONLY_PENALTY, "readonly-mount");
            }
            _ => {}
        }
    }
    // Defense in depth: self-owned binaries carry no escalation value even
    // if they slip past the aggregation above.
    if hit.uid == utils::euid() {
        score.add(scoring::SELF_OWNED_PENALTY, "self-owned");
    }
    score
}

/// Pure fstab line classifier — one risky mount option per line.
fn fstab_line_finding(line: &str) -> Option<(Severity, String)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    if line.contains("no_root_squash") {
        return Some((
            Severity::High,
            format!("NFS export with no_root_squash: {line}"),
        ));
    }
    if let Some(pos) = line.find("credentials=") {
        return Some((
            Severity::Medium,
            format!(
                "mount references a credentials file: {}",
                line[pos..].split(',').next().unwrap_or("")
            ),
        ));
    }
    None
}

const CREDENTIAL_PATH_EXCLUSIONS: &[&str] = &[
    "/etc/apparmor.d/",
    "/etc/selinux/",
    "/usr/share/doc/",
    "/usr/share/man/",
    "/usr/lib/",
    "/usr/share/applications/",
];

/// Returns `true` when `path` sits in a non-credential system tree (such as
/// AppArmor/SELinux policy directories or documentation) where filenames like
/// `1password` are application profiles, not secrets.
pub fn is_excluded_from_credential_detection(path: &Path) -> bool {
    let s = path.to_string_lossy();
    CREDENTIAL_PATH_EXCLUSIONS.iter().any(|p| s.starts_with(p))
}

/// Extract absolute file paths referenced by `ExecStart`, `ExecStartPre`,
/// `ExecStartPost`, and `EnvironmentFile` directives in a systemd unit file.
pub fn extract_systemd_target_paths(content: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        let Some((key, val)) = trimmed.split_once('=') else {
            continue;
        };
        let key = key.trim();
        if !matches!(
            key,
            "ExecStart" | "ExecStartPre" | "ExecStartPost" | "EnvironmentFile"
        ) {
            continue;
        }
        // Strip leading systemd command prefixes (-, @, +, !, :).
        let cleaned = val.trim().trim_start_matches(|c| matches!(c, '-' | '@' | '+' | '!' | ':'));
        let first = cleaned.split_whitespace().next().unwrap_or("");
        if first.starts_with('/') {
            let p = PathBuf::from(first);
            if !out.contains(&p) {
                out.push(p);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// Triage round 6 (P2-B): credential-file evidence states — empty and
    /// comment-only stay Info, unreadable non-empty escalates with the
    /// byte count from stat().
    #[test]
    fn parses_systemd_exec_and_env_targets() {
        let unit = "[Service]
# ExecStart=/ignored/comment
ExecStart=-+/usr/local/bin/backup.sh --full
EnvironmentFile=-/etc/default/custom-app
ExecStartPre=@/opt/scripts/prep.py
";
        let paths = extract_systemd_target_paths(unit);
        assert_eq!(
            paths,
            vec![
                PathBuf::from("/usr/local/bin/backup.sh"),
                PathBuf::from("/etc/default/custom-app"),
                PathBuf::from("/opt/scripts/prep.py"),
            ]
        );
    }

    #[test]
    fn credential_file_evidence_states() {
        let tmp = tempfile::tempdir().unwrap();
        let empty = tmp.path().join("empty-secrets.conf");
        fs::write(&empty, b"").unwrap();
        let (line, escalate) = render_credential_file(&classify_credential_file(&empty));
        assert!(!escalate);
        assert!(
            line.ends_with("present but empty — not a credential leak"),
            "{line}"
        );

        let comments = tmp.path().join("comments-secrets.conf");
        fs::write(&comments, b"# header\n# nothing here\n").unwrap();
        let (line, escalate) = render_credential_file(&classify_credential_file(&comments));
        assert!(!escalate);
        assert!(line.contains("present, only comments"), "{line}");

        let entries = tmp.path().join("pap-secrets");
        fs::write(&entries, b"# client server secret IP\n\"user\" * \"s3cret\" *\n").unwrap();
        let (line, escalate) = render_credential_file(&classify_credential_file(&entries));
        assert!(escalate, "readable non-empty credential file must escalate: {line}");
        assert_eq!(line, entries.display().to_string());

        let locked = tmp.path().join("chap-secrets");
        fs::write(&locked, b"\"u\" * \"p\" *\n").unwrap();
        let mut perms = fs::metadata(&locked).unwrap().permissions();
        perms.set_mode(0o000);
        fs::set_permissions(&locked, perms).unwrap();
        let ev = classify_credential_file(&locked);
        let (line, escalate) = render_credential_file(&ev);
        assert!(escalate, "unreadable non-empty must escalate: {line}");
        assert!(line.contains("bytes"), "{line}");
        assert!(line.contains("non-empty (unreadable — contents unverified)"), "{line}");
        // restore so tempdir drop can remove it
        let mut perms = fs::metadata(&locked).unwrap().permissions();
        perms.set_mode(0o600);
        fs::set_permissions(&locked, perms).unwrap();
    }

    /// Triage round 5 (P2-B): only a non-empty *permitted* capability set
    /// is listed — residue and inheritable-only xattrs never render as
    /// `(none)` entries.
    #[test]
    fn caps_without_permitted_set_are_not_listed() {
        assert_eq!(caps_for_listing(None), None, "no xattr at all");
        assert_eq!(caps_for_listing(Some((0, 0))), None, "setcap -r residue");
        assert_eq!(
            caps_for_listing(Some((0, 0x0000_0002))),
            None,
            "inheritable-only is inert — must not render (none)"
        );
        assert_eq!(
            caps_for_listing(Some((0x0000_0010, 0))),
            Some((0x0000_0010, 0)),
            "real permitted set (cap_net_raw) is listed"
        );
        assert_eq!(
            caps_for_listing(Some((0x0000_0010, 0x0000_0010))),
            Some((0x0000_0010, 0x0000_0010)),
            "permitted + inheritable is listed"
        );
    }

    /// Build a mixed tree and assert the parallel walker produces EXACTLY
    /// the serial (walkdir) results — same file hits, same ww dirs, same
    /// executable coverage. This is the "tanpa mengorbankan apa pun"
    /// contract of the parallel walk.
    #[test]
    fn parallel_walk_matches_serial_reference() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let deep = root.join("a/deep/nested");
        std::fs::create_dir_all(&deep).unwrap();
        // World-writable dir without sticky (finding).
        let ww = root.join("a/wwdir");
        std::fs::create_dir(&ww).unwrap();
        std::fs::set_permissions(&ww, std::fs::Permissions::from_mode(0o777)).unwrap();
        // SUID binary (finding) + plain executable (coverage) + plain file.
        let suid = root.join("a/tool-suid");
        std::fs::write(&suid, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&suid, std::fs::Permissions::from_mode(0o4755)).unwrap();
        let plain = root.join("a/deep/plain-exec");
        std::fs::write(&plain, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&plain, std::fs::Permissions::from_mode(0o755)).unwrap();
        let nonexec = root.join("a/notes.txt");
        std::fs::write(&nonexec, b"data").unwrap();
        // Symlink to the SUID binary (same dev/ino → dedup later) and a
        // broken link (skipped by both walkers).
        std::os::unix::fs::symlink(&suid, root.join("a/link-suid")).unwrap();
        std::os::unix::fs::symlink(root.join("missing-target"), root.join("a/broken")).unwrap();
        // Symlinked world-writable dir: followed for classification, never
        // descended (identical to the walkdir semantics).
        std::os::unix::fs::symlink(&ww, root.join("a/wwlink")).unwrap();

        let (mut pf, mut pw, pe) = walk_parallel(root);
        let (mut sf, mut sw, se) = walk_serial(root);
        pf.sort_by(|a, b| a.path.cmp(&b.path));
        sf.sort_by(|a, b| a.path.cmp(&b.path));
        pw.sort_by(|a, b| a.path.cmp(&b.path));
        sw.sort_by(|a, b| a.path.cmp(&b.path));

        let ppaths: Vec<_> = pf.iter().map(|f| f.path.clone()).collect();
        let spaths: Vec<_> = sf.iter().map(|f| f.path.clone()).collect();
        assert_eq!(ppaths.len(), spaths.len(), "file hits differ");
        for (p, s) in ppaths.iter().zip(spaths.iter()) {
            assert_eq!(p, s);
        }
        let sflags = |hits: &[FileHit]| -> Vec<(bool, bool, bool)> {
            hits.iter().map(|f| (f.suid, f.via_symlink, f.unusual)).collect()
        };
        assert_eq!(sflags(&pf), sflags(&sf), "classification flags differ");
        let pww: Vec<_> = pw.iter().map(|d| d.path.clone()).collect();
        let sww: Vec<_> = sw.iter().map(|d| d.path.clone()).collect();
        assert_eq!(pww.len(), sww.len(), "ww dirs differ: {pww:?} vs {sww:?}");
        assert_eq!(pe, se, "executable coverage differs");
        // The fixture must actually exercise the interesting classes.
        assert!(sflags(&sf).iter().any(|(suid, _, _)| *suid));
        assert!(sflags(&sf).iter().any(|(_, sym, _)| *sym));
        assert!(sww.iter().any(|p| p == &ww));
    }
    fn make_hit(path: &str, suid: bool, unusual: bool, uid: u32) -> FileHit {
        FileHit {
            path: PathBuf::from(path),
            uid,
            gid: 0,
            mode: if suid { 0o4755 } else { 0o0755 },
            suid,
            sgid: false,
            world_writable: false,
            unusual,
            executable: true,
            caps: None,
            dev: 0,
            ino: 0,
            via_symlink: false,
        }
    }

    #[test]
    fn flags_suid_fixture_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("fixture");
        std::fs::write(&file, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o4755)).unwrap();

        let meta = std::fs::symlink_metadata(&file).unwrap();
        assert!(utils::is_suid(&meta));
        assert!(!utils::is_sgid(&meta));
        assert_eq!(meta.permissions().mode() & utils::SUID, utils::SUID);
        assert_eq!(utils::mode_string(meta.permissions().mode()), "rwsr-xr-x");
    }

    #[test]
    fn unusual_location_is_component_wise() {
        assert!(!is_unusual(Path::new("/usr/bin/passwd")));
        assert!(!is_unusual(Path::new("/usr/local/bin/tool")));
        assert!(is_unusual(Path::new("/home/user/evil")));
        // Component-wise matching: /usr/binX is NOT under /usr/bin.
        assert!(is_unusual(Path::new("/usr/binx/evil")));
        // Third-party package prefixes are NOT unusual (triage v0.2.2):
        // Chrome lives in /opt, VS Codium in /usr/share.
        assert!(!is_unusual(Path::new("/opt/google/chrome/chrome-sandbox")));
        assert!(!is_unusual(Path::new("/opt/zoom/chrome-sandbox")));
        assert!(!is_unusual(Path::new("/usr/share/codium/chrome-sandbox")));
        assert!(is_unusual(Path::new("/tmp/planted/chrome-sandbox")));
        assert!(is_unusual(Path::new("/var/tmp/evil-suid")));
    }

    #[test]
    fn whitelist_covers_distribution_binaries_and_electron() {
        assert!(is_known_suid("passwd"));
        assert!(is_known_suid("sudo"));
        assert!(is_known_suid("chrome-sandbox"));
        assert!(is_known_suid("chrome_sandbox"));
        assert!(is_known_suid("zoom-chrome-sandbox")); // suffix match
        assert!(!is_known_suid("evil"));
        // The full whitelist predicate: known name AND package-like
        // location — chrome-sandbox in /opt is the standard Electron
        // helper shape, a chrome-sandbox in /tmp is not.
        let known_in_package = is_known_suid("chrome-sandbox")
            && !is_unusual(Path::new("/opt/google/chrome/chrome-sandbox"));
        assert!(known_in_package);
        let known_planted = is_known_suid("chrome-sandbox")
            && !is_unusual(Path::new("/tmp/chrome-sandbox"));
        assert!(!known_planted);
    }

    #[test]
    fn classification_separates_noise_from_signal() {
        let scanner = SuidSgidScanner;
        let mounts = MountTable::parse("");
        let mut cache = ReachabilityCache::new();
        let files = vec![
            make_hit("/usr/bin/passwd", true, false, 0),          // whitelisted
            make_hit("/home/me/tool", true, true, utils::euid()), // self-owned
            make_hit("/opt/evil", true, true, 0),                 // unusual + root
            make_hit("/usr/bin/fishy", true, false, 0),           // standard path, unknown
        ];
        let res = scanner.report_suid_sgid(&files, &mounts, &mut cache);
        let listed: Vec<&String> = res.findings.iter().collect();
        assert!(!listed.iter().any(|l| l.contains("/usr/bin/passwd")));
        assert!(!listed.iter().any(|l| l.contains("/home/me/tool")));
        let evil = listed.iter().find(|l| l.contains("/opt/evil")).expect("listed");
        assert!(evil.contains("risk 75"), "unusual root SUID scores 75: {evil}");
        assert!(listed.iter().any(|l| l.contains("/usr/bin/fishy")));
        assert_eq!(res.severity, Severity::High); // root-owned unusual SUID
    }

    #[test]
    fn gtfobins_suid_is_critical() {
        let scanner = SuidSgidScanner;
        let mounts = MountTable::parse("");
        let mut cache = ReachabilityCache::new();
        let files = vec![make_hit("/usr/bin/vim", true, false, 0)];
        let res = scanner.report_suid_sgid(&files, &mounts, &mut cache);
        assert_eq!(res.severity, Severity::Critical);
        assert!(res.findings.iter().any(|l| l.contains("GTFOBins")));
    }

    #[test]
    fn nosuid_mount_defuses_standard_unknown_suid() {
        let scanner = SuidSgidScanner;
        let mounts = MountTable::parse("/dev/sda /usr ext4 rw,nosuid 0 0\n");
        let mut cache = ReachabilityCache::new();
        let files = vec![make_hit("/usr/bin/unknown-tool", true, false, 0)];
        let res = scanner.report_suid_sgid(&files, &mounts, &mut cache);
        assert_eq!(res.severity, Severity::Info);
        assert!(res.findings.iter().any(|l| l.contains("rated Info by risk scoring")));
        // Never listed as a scored finding line (uid=... path [risk ...]).
        assert!(!res.findings.iter().any(|l| l.contains("uid=") && l.contains("/usr/bin/unknown-tool")));
    }

    #[test]
    fn private_directory_hides_findings() {
        let scanner = SuidSgidScanner;
        let mounts = MountTable::parse("");
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let hit = FileHit {
            path: dir.path().join("evil"),
            uid: 0,
            gid: 0,
            mode: 0o4755,
            suid: true,
            sgid: false,
            world_writable: false,
            unusual: true,
            executable: true,
            caps: None,
            dev: 0,
            ino: 1,
            via_symlink: false,
        };
        let files = vec![hit];
        let res = scanner.report_suid_sgid(&files, &mounts, &mut ReachabilityCache::new());
        assert_eq!(res.severity, Severity::Info);
        assert!(res.findings.iter().any(|l| l.contains("private trees")));
        assert!(res.findings.iter().any(|l| l.contains("(blocked at")));
    }

    #[test]
    fn whitelist_requires_standard_location() {
        let scanner = SuidSgidScanner;
        let mounts = MountTable::parse("");
        let mut cache = ReachabilityCache::new();
        let files = vec![
            make_hit("/usr/bin/sudoedit", true, false, 0), // standard: aggregate
            make_hit("/etc/sudoedit", true, true, 0),      // planted name: finding
        ];
        let res = scanner.report_suid_sgid(&files, &mounts, &mut cache);
        let listed: Vec<&String> = res.findings.iter().collect();
        assert!(!listed.iter().any(|l| l.contains("/usr/bin/sudoedit")));
        let planted = listed.iter().find(|l| l.contains("/etc/sudoedit")).expect("listed");
        assert!(planted.contains("suid-root"), "{planted}");
        assert!(planted.contains("unusual-location"), "{planted}");
        assert_eq!(res.severity, Severity::High); // 50 + 25 = 75
    }

    #[test]
    fn accounting_header_closes_over_all_buckets() {
        let scanner = SuidSgidScanner;
        let mounts = MountTable::parse("");
        let mut cache = ReachabilityCache::new();
        let files = vec![
            make_hit("/usr/bin/passwd", true, false, 0),          // whitelisted
            make_hit("/home/me/tool", true, true, utils::euid()), // self-owned
            make_hit("/opt/evil", true, true, 0),                 // listed
            make_hit("/usr/bin/fishy", true, false, 0),           // listed
        ];
        let res = scanner.report_suid_sgid(&files, &mounts, &mut cache);
        let header = res
            .findings
            .iter()
            .find(|l| l.contains("unique binaries"))
            .expect("accounting header");
        assert!(header.contains("4 SUID / 0 SGID flags across 4 unique binaries"), "{header}");
        assert!(header.contains("1 standard-whitelisted, 1 owned by the current user"), "{header}");
        assert!(!res.findings.iter().any(|l| l.contains("accounting gap")));
    }

    #[test]
    fn world_writable_dir_in_private_tree_is_skipped() {
        let scanner = SuidSgidScanner;
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let inner = dir.path().join("wild");
        std::fs::create_dir(&inner).unwrap();
        std::fs::set_permissions(&inner, std::fs::Permissions::from_mode(0o777)).unwrap();

        let dirs = vec![WwDir {
            path: inner,
            mode: 0o777,
        }];
        let res = scanner.report_world_writable_dirs(&dirs, &mut ReachabilityCache::new());
        assert_eq!(res.severity, Severity::Info);
        assert!(res.findings.iter().any(|l| l.contains("private trees")));
    }

    #[test]
    fn fstab_detection() {
        let (severity, finding) =
            fstab_line_finding("host:/export /mnt nfs defaults,no_root_squash 0 0").expect("nfs");
        assert_eq!(severity, Severity::High);
        assert!(finding.contains("no_root_squash"));
        let (severity, _) =
            fstab_line_finding("/dev/sda1 /mnt/backup ext4 credentials=/root/smb.cred 0 0")
                .expect("cred");
        assert_eq!(severity, Severity::Medium);
        assert!(fstab_line_finding("UUID=... / ext4 defaults 0 1").is_none());
        assert!(fstab_line_finding("# comment").is_none());
    }

    #[test]
    fn prune_list_hits_container_stores_but_not_usr_bin() {
        let probe = |p: &str| {
            PRUNE_SUBSTRINGS
                .iter()
                .any(|n| p.contains(n))
        };
        assert!(probe("/home/jayy/.local/share/containers/storage/overlay/x/diff/usr/bin/chage"));
        assert!(probe("/var/lib/docker/overlay2/abc/diff/usr/bin/passwd"));
        assert!(probe("/home/u/.cache/mozilla"));
        assert!(!probe("/usr/bin/passwd"));
        assert!(!probe("/home/jayy/.config/dolphin_anty/browser/1/chrome-sandbox"));
    }
}
