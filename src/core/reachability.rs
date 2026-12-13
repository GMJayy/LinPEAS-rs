//! Path reachability analysis with memoization.
//!
//! A finding is only exploitable when another user can actually *reach* the
//! path: every ancestor directory must grant traverse permission along the
//! chain. Three verdicts (industry-standard exposure classes):
//!
//! - [`Reach::Public`] — every ancestor grants `others` traverse; any local
//!   user can reach the path;
//! - [`Reach::GroupShared`] — some ancestor blocks `others` but grants
//!   `group` traverse, **and** that group has members beyond the directory
//!   owner (checked against /etc/group + /etc/passwd): the path is exposed
//!   to a real set of other users;
//! - [`Reach::Private`] — the chain is closed: a `0700`/`0750` tree whose
//!   group has no foreign members, a missing/broken ancestor, or a
//!   non-directory ancestor. Findings here are not cross-user exposure.
//!
//! The private-user-group shape is the key false-positive control: a
//! `0750` home owned by `jayy:jayy` (Ubuntu 24.04 default) is *Private*,
//! while `0770 /srv/project` with group `devteam(alice,bob)` is
//! *GroupShared*.
//!
//! Per-ancestor states are memoized in a `HashMap<PathBuf,
//! Option<AncestorState>>`: ancestors are walked bottom-up first (a cached
//! verdict short-circuits), uncached ancestors are evaluated top-down with
//! `std::fs::metadata()` — following symlinks, exactly like kernel path
//! resolution. Siblings share the chain, so after the first query the cost
//! is a few hashmap lookups.
//!
//! Every non-`Public` verdict carries **evidence**: the blocking ancestor
//! and its mode, so aggregate lines can show *why* something was classified
//! private instead of asking the reader to trust the claim.

use std::collections::HashMap;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::core::utils;

/// Exposure class of a path, judged over its ancestor chain only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reach {
    /// Any local user can traverse to the path.
    Public,
    /// Blocked from `others` but traversable by a group with foreign
    /// members — exposure to that group.
    GroupShared,
    /// No other user can traverse to the path.
    Private,
}

/// Memoized facts about one ancestor directory (stat-followed).
#[derive(Debug, Clone, Copy)]
struct AncestorState {
    is_dir: bool,
    mode: u32,
    uid: u32,
    gid: u32,
    others_traverse: bool,
    group_traverse: bool,
}

/// Evidence for a non-`Public` verdict: the blocking ancestor and its mode.
pub type ReachEvidence = Option<(PathBuf, u32)>;

#[derive(Debug, Default)]
pub struct ReachabilityCache {
    /// Per-ancestor state; `None` = stat failed (missing or broken chain).
    states: HashMap<PathBuf, Option<AncestorState>>,
}

impl ReachabilityCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Classify the ancestor chain of `path`. The target's own bits are
    /// judged by the caller; this is purely about the path chain.
    pub fn classify(&mut self, path: &Path) -> (Reach, ReachEvidence) {
        let ancestors: Vec<PathBuf> = path
            .ancestors()
            .skip(1)
            .map(|p| p.to_path_buf())
            .collect();
        if ancestors.is_empty() {
            return (Reach::Public, None);
        }

        // Bottom-up first: a cached `false`-ish state short-circuits, a
        // cached `true` state stops the descent. Missing states are
        // collected and evaluated top-down so every prefix is memoized.
        for ancestor in ancestors.iter().rev() {
            if let Some(Some(state)) = self.states.get(ancestor) {
                if state.others_traverse {
                    break; // all higher ancestors known good
                }
                return private_at(ancestor, state.mode);
            }
        }

        for ancestor in &ancestors {
            if !self.states.contains_key(ancestor) {
                let state = std::fs::metadata(ancestor).ok().map(|meta| {
                    let mode = meta.permissions().mode();
                    AncestorState {
                        is_dir: meta.is_dir(),
                        mode,
                        uid: meta.uid(),
                        gid: meta.gid(),
                        others_traverse: meta.is_dir() && mode & 0o001 != 0,
                        group_traverse: meta.is_dir() && mode & 0o010 != 0,
                    }
                });
                self.states.insert(ancestor.clone(), state);
            }
        }

        // Verdict over the full chain, top-down. Blocking ancestors are
        // collected so the GroupShared test can run over all of them.
        let mut blocking: ReachEvidence = None;
        let mut group_blocked = false;
        let mut blocking_ancs: Vec<&std::path::Path> = Vec::new();
        for ancestor in &ancestors {
            match self.states.get(ancestor).and_then(|s| *s) {
                // Missing or non-directory ancestor: chain unusable.
                None => return (Reach::Private, Some((ancestor.clone(), 0))),
                Some(state) if !state.is_dir => {
                    return (Reach::Private, Some((ancestor.clone(), state.mode)));
                }
                Some(state) => {
                    if !state.others_traverse {
                        if blocking.is_none() {
                            blocking = Some((ancestor.clone(), state.mode));
                        }
                        blocking_ancs.push(ancestor);
                        if !state.group_traverse {
                            group_blocked = true;
                        }
                    }
                }
            }
        }

        let verdict = match blocking {
            None => (Reach::Public, None),
            Some((ref anc, mode)) if group_blocked => (Reach::Private, Some((anc.clone(), mode))),
            Some((ref anc, mode)) => {
                // Every blocking ancestor grants group traverse — but a
                // foreign user must be able to traverse ALL of them to
                // reach the path: one blocking ancestor whose group admits
                // nobody else makes the whole chain private. Hence `.all`.
                let shared = blocking_ancs.iter().all(|a| {
                    self.states
                        .get(*a)
                        .and_then(|s| *s)
                        .map(|st| utils::group_has_foreign_members(st.gid, st.uid))
                        .unwrap_or(false)
                });
                if shared {
                    (Reach::GroupShared, Some((anc.clone(), mode)))
                } else {
                    (Reach::Private, Some((anc.clone(), mode)))
                }
            }
        };
        verdict
    }

    /// True when some set of *other* users can traverse to `path`
    /// (`Public` or `GroupShared`). Group members count: they can execute
    /// the binary and read the file just the same.
    pub fn is_reachable_by_others(&mut self, path: &Path) -> bool {
        self.classify(path).0 != Reach::Private
    }

    /// Strict exposure class for secrets/permission findings: `GroupShared`
    /// exposure is one level weaker than `Public`.
    pub fn exposure_class(&mut self, path: &Path) -> (Reach, ReachEvidence) {
        self.classify(path)
    }
}

fn private_at(ancestor: &Path, mode: u32) -> (Reach, ReachEvidence) {
    (Reach::Private, Some((ancestor.to_path_buf(), mode)))
}

/// Render reach evidence for a report line: `(blocked at /home/jayy, mode
/// rwxr-x---)` — empty string when there is nothing to show.
pub fn render_evidence(evidence: &ReachEvidence) -> String {
    match evidence {
        Some((ancestor, mode)) if *mode == 0 && ancestor.as_os_str().is_empty() => String::new(),
        Some((ancestor, mode)) if *mode == 0 => {
            format!(" (blocked at {})", ancestor.display())
        }
        Some((ancestor, mode)) => format!(
            " (blocked at {}, mode {})",
            ancestor.display(),
            utils::mode_string(*mode)
        ),
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    fn set_mode(path: &Path, mode: u32) {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn private_home_blocks_reachability() {
        let dir = tempfile::tempdir().unwrap();
        set_mode(dir.path(), 0o700);
        let file = dir.path().join("credentials.conf");
        fs::write(&file, b"x").unwrap();

        let mut cache = ReachabilityCache::new();
        let (reach, evidence) = cache.classify(&file);
        assert_eq!(reach, Reach::Private);
        let evidence = evidence.expect("evidence");
        assert_eq!(evidence.0, dir.path());
        assert_eq!(utils::mode_string(evidence.1), "rwx------");
    }

    #[test]
    fn group_only_home_with_empty_group_is_private() {
        // 0750 home (Ubuntu 24.04 default shape): group has no foreign
        // members in the test environment's /etc/group (tempdir group is
        // the process group, which carries no supplementary members).
        let dir = tempfile::tempdir().unwrap();
        set_mode(dir.path(), 0o750);
        let file = dir.path().join("open.conf");
        fs::write(&file, b"x").unwrap();

        let mut cache = ReachabilityCache::new();
        let (reach, evidence) = cache.classify(&file);
        assert_eq!(reach, Reach::Private);
        assert_eq!(evidence.expect("evidence").0, dir.path());
        assert!(!cache.is_reachable_by_others(&file));
    }

    #[test]
    fn traversable_chain_is_public() {
        let dir = tempfile::tempdir().unwrap();
        set_mode(dir.path(), 0o755);
        let file = dir.path().join("open.conf");
        fs::write(&file, b"x").unwrap();

        let mut cache = ReachabilityCache::new();
        let (reach, evidence) = cache.classify(&file);
        assert_eq!(reach, Reach::Public);
        assert!(evidence.is_none());
    }

    #[test]
    fn nested_private_directory_blocks() {
        let dir = tempfile::tempdir().unwrap();
        set_mode(dir.path(), 0o755);
        let inner = dir.path().join("private");
        fs::create_dir(&inner).unwrap();
        set_mode(&inner, 0o700);
        let file = inner.join("secret.conf");
        fs::write(&file, b"x").unwrap();

        let mut cache = ReachabilityCache::new();
        let (reach, evidence) = cache.classify(&file);
        assert_eq!(reach, Reach::Private);
        // The evidence names the *blocking* ancestor, not the file.
        assert_eq!(evidence.expect("evidence").0, inner);
    }

    #[test]
    fn memoization_warms_shared_prefixes() {
        let dir = tempfile::tempdir().unwrap();
        set_mode(dir.path(), 0o755);
        let first = dir.path().join("a.conf");
        let second = dir.path().join("b.conf");
        fs::write(&first, b"x").unwrap();
        fs::write(&second, b"x").unwrap();

        let mut cache = ReachabilityCache::new();
        assert!(cache.is_reachable_by_others(&first));
        let warmed = cache.states.len();
        assert!(warmed > 0, "first query must populate the cache");

        // Second query for a sibling needs no new stats.
        assert!(cache.is_reachable_by_others(&second));
        assert_eq!(cache.states.len(), warmed);
    }

    #[test]
    fn missing_intermediate_directory_is_unreachable() {
        let dir = tempfile::tempdir().unwrap();
        set_mode(dir.path(), 0o755);
        let ghost = dir.path().join("no-such-dir").join("file.conf");

        let mut cache = ReachabilityCache::new();
        let (reach, evidence) = cache.classify(&ghost);
        assert_eq!(reach, Reach::Private);
        assert_eq!(evidence.expect("evidence").0, dir.path().join("no-such-dir"));
    }

    #[test]
    fn missing_target_on_traversable_chain_is_public() {
        // The contract judges the ancestor chain only — callers check the
        // target's own existence/type before asking about reachability.
        let dir = tempfile::tempdir().unwrap();
        set_mode(dir.path(), 0o755);
        let ghost = dir.path().join("does-not-exist");

        let mut cache = ReachabilityCache::new();
        assert_eq!(cache.classify(&ghost).0, Reach::Public);
    }

    #[test]
    fn evidence_rendering() {
        assert_eq!(render_evidence(&None), "");
        let ev = Some((PathBuf::from("/home/jayy"), 0o750));
        assert_eq!(
            render_evidence(&ev),
            " (blocked at /home/jayy, mode rwxr-x---)"
        );
    }
}
