//! Contextual risk scoring — replaces hardcoded severity levels for
//! SUID/SGID binaries, file capabilities and cron configuration with a
//! transparent weighted score.
//!
//! Every weight application records its reason, so a finding line can show
//! exactly why it scored the way it did (`risk 115: suid-root +50,
//! gtfobins +40, unusual-location +25`). The final mapping:
//!
//! - `>= 80`   -> Critical
//! - `50..=79` -> High
//! - `20..=49` -> Medium
//! - `< 20`    -> Info
//!
//! Negative scores (self-owned files, `nosuid`/`noexec` mounts, private
//! directories) land in the Info bucket by construction.

use crate::core::types::Severity;

// --- privileged binaries (SUID/SGID) ---------------------------------------
/// Base weight for a root-owned SUID binary.
pub const ROOT_SUID_BASE: i32 = 50;
/// Non-root SUID (executes as some service uid) — notably weaker.
pub const NON_ROOT_SUID_BASE: i32 = 15;
pub const ROOT_SGID_BASE: i32 = 25;
pub const NON_ROOT_SGID_BASE: i32 = 10;
pub const GTFOBINS_BONUS: i32 = 40;
pub const GTFOBINS_SGID_BONUS: i32 = 20;
pub const UNUSUAL_PATH_BONUS: i32 = 25;
pub const WORLD_WRITABLE_BONUS: i32 = 50;

// --- file capabilities -------------------------------------------------------
pub const CAPS_DANGEROUS_BASE: i32 = 55;
pub const CAPS_BENIGN_BASE: i32 = 10;
/// The `security.capability` xattr is root-owned by kernel design — file
/// uid 0 carries NO risk signal and must not raise the score.
pub const CAPS_NON_ROOT_BASE: i32 = 10;
/// Capabilities set by a distro package (dpkg info lists) are by-design —
/// unpackaged capability files are the genuinely interesting ones.
pub const PACKAGE_PROVIDED_PENALTY: i32 = -40;

// --- cron configuration ------------------------------------------------------
pub const CRON_ROOT_BASE: i32 = 20;
pub const CRON_FOREIGN_OWNER_BONUS: i32 = 55;
pub const CRON_WORLD_WRITABLE_BONUS: i32 = 60;
pub const CRON_PATH_ELEMENT_BONUS: i32 = 45;

// --- context penalties ---------------------------------------------------------
/// Files owned by the auditing user grant no new privileges.
pub const SELF_OWNED_PENALTY: i32 = -100;
/// SUID/SGID bits are ignored on `nosuid` mounts.
pub const NOSUID_PENALTY: i32 = -70;
/// Executables on `noexec` mounts cannot run at all.
pub const NOEXEC_PENALTY: i32 = -40;
/// Read-only mounts cannot be tampered with.
pub const READONLY_PENALTY: i32 = -15;

/// Map a total score onto the severity ladder.
pub fn severity_from_score(total: i32) -> Severity {
    if total >= 80 {
        Severity::Critical
    } else if total >= 50 {
        Severity::High
    } else if total >= 20 {
        Severity::Medium
    } else {
        Severity::Info
    }
}

/// Accumulates weighted risk factors together with their reasons.
#[derive(Debug, Default)]
pub struct RiskScore {
    points: i32,
    changes: Vec<(i32, &'static str)>,
}

impl RiskScore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add `points` with a short reason; chainable.
    pub fn add(&mut self, points: i32, reason: &'static str) -> &mut Self {
        self.points += points;
        self.changes.push((points, reason));
        self
    }

    pub fn total(&self) -> i32 {
        self.points
    }

    pub fn severity(&self) -> Severity {
        severity_from_score(self.points)
    }

    /// One-line explanation, e.g. `risk 90: suid-root +50, gtfobins +40`.
    pub fn summary(&self) -> String {
        if self.changes.is_empty() {
            return "risk 0 (no factors)".to_string();
        }
        let parts: Vec<String> = self
            .changes
            .iter()
            .map(|(pts, why)| format!("{why} {pts:+}"))
            .collect();
        format!("risk {}: {}", self.total(), parts.join(", "))
    }
}

/// O(1) GTFOBins membership test over a static `HashSet` (re-exported so
/// scoring is the single classification entry point for callers).
pub use crate::core::gtfobins::is_gtfo_bin;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_mapping_boundaries() {
        assert_eq!(severity_from_score(80), Severity::Critical);
        assert_eq!(severity_from_score(115), Severity::Critical);
        assert_eq!(severity_from_score(79), Severity::High);
        assert_eq!(severity_from_score(50), Severity::High);
        assert_eq!(severity_from_score(49), Severity::Medium);
        assert_eq!(severity_from_score(20), Severity::Medium);
        assert_eq!(severity_from_score(19), Severity::Info);
        assert_eq!(severity_from_score(-100), Severity::Info);
    }

    #[test]
    fn root_suid_with_gtfobins_is_critical() {
        let mut score = RiskScore::new();
        score
            .add(ROOT_SUID_BASE, "suid-root")
            .add(GTFOBINS_BONUS, "gtfobins")
            .add(UNUSUAL_PATH_BONUS, "unusual-location");
        assert_eq!(score.total(), 115);
        assert_eq!(score.severity(), Severity::Critical);
        assert!(score.summary().contains("suid-root +50"));
    }

    #[test]
    fn nosuid_defuses_suid() {
        let mut score = RiskScore::new();
        score.add(ROOT_SUID_BASE, "suid-root");
        score.add(NOSUID_PENALTY, "nosuid-mount");
        assert_eq!(score.total(), ROOT_SUID_BASE + NOSUID_PENALTY);
        assert_eq!(score.severity(), Severity::Info);
    }

    #[test]
    fn self_owned_is_not_escalation() {
        let mut score = RiskScore::new();
        score.add(ROOT_SUID_BASE, "suid-root");
        score.add(SELF_OWNED_PENALTY, "self-owned");
        assert_eq!(score.severity(), Severity::Info);
    }

    #[test]
    fn world_writable_root_suid_is_critical() {
        let mut score = RiskScore::new();
        score
            .add(ROOT_SUID_BASE, "suid-root")
            .add(WORLD_WRITABLE_BONUS, "world-writable");
        assert_eq!(score.severity(), Severity::Critical);
    }

    #[test]
    fn standard_path_root_suid_is_high() {
        let mut score = RiskScore::new();
        score.add(ROOT_SUID_BASE, "suid-root");
        assert_eq!(score.severity(), Severity::High);
    }

    #[test]
    fn cron_calibration() {
        let mut ww = RiskScore::new();
        ww.add(CRON_ROOT_BASE, "root-scheduled")
            .add(CRON_WORLD_WRITABLE_BONUS, "world-writable");
        assert_eq!(ww.severity(), Severity::Critical);

        let mut foreign = RiskScore::new();
        foreign
            .add(CRON_ROOT_BASE, "root-scheduled")
            .add(CRON_FOREIGN_OWNER_BONUS, "foreign-owner");
        assert_eq!(foreign.severity(), Severity::High);

        let mut path = RiskScore::new();
        path.add(CRON_ROOT_BASE, "root-scheduled")
            .add(CRON_PATH_ELEMENT_BONUS, "writable-path-element");
        assert_eq!(path.severity(), Severity::High);
    }

    #[test]
    fn caps_calibration() {
        // xattr ownership is root by kernel design — no root-owned factor.
        let mut unpackaged_dangerous = RiskScore::new();
        unpackaged_dangerous.add(CAPS_DANGEROUS_BASE, "dangerous-capabilities");
        assert_eq!(unpackaged_dangerous.severity(), Severity::High);

        let mut user_dangerous = RiskScore::new();
        user_dangerous
            .add(CAPS_DANGEROUS_BASE, "dangerous-capabilities")
            .add(CAPS_NON_ROOT_BASE, "non-root-owner");
        assert_eq!(user_dangerous.severity(), Severity::High);

        // Distro-package capabilities are by-design → Info, not a flood.
        let mut packaged_dangerous = RiskScore::new();
        packaged_dangerous
            .add(CAPS_DANGEROUS_BASE, "dangerous-capabilities")
            .add(PACKAGE_PROVIDED_PENALTY, "distro-package-provided");
        assert_eq!(packaged_dangerous.severity(), Severity::Info);

        let mut packaged_benign = RiskScore::new();
        packaged_benign
            .add(CAPS_BENIGN_BASE, "benign-capabilities")
            .add(PACKAGE_PROVIDED_PENALTY, "distro-package-provided");
        assert_eq!(packaged_benign.severity(), Severity::Info);

        let mut unpackaged_benign = RiskScore::new();
        unpackaged_benign.add(CAPS_BENIGN_BASE, "benign-capabilities");
        assert_eq!(unpackaged_benign.severity(), Severity::Info);
    }
}
