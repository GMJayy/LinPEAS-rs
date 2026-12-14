//! Core building blocks shared by every audit module.
//!
//! - [`types`]: the `AuditModule` contract, `AuditResult`, `Severity`,
//!   `SkipReason`, `AuditError`.
//! - [`utils`]: safe streaming readers + permission-bit helpers (no forks).
//! - [`gtfobins`]: static GTFOBins subset for SUID/sudo classification.
//! - [`cve`]: version-range CVE hint tables (sudo/kernel/polkit/...).
//! - [`redaction`]: targeted credential masking (`«N chars masked»`) —
//!   word-boundary key matching, safe-key overrides, no over-masking.
//! - [`reachability`]: memoized path-traversal analysis (private-directory
//!   false-positive control).
//! - [`mounts`]: parsed /proc/mounts table (nosuid/noexec/ro awareness).
//! - [`scoring`]: contextual weighted risk scoring with transparent reasons.
//! - [`entropy`]: Shannon-entropy gating for secret candidates.

pub mod cve;
pub mod entropy;
pub mod gtfobins;
pub mod mounts;
pub mod reachability;
pub mod redaction;
pub mod scoring;
pub mod sensitive_keys;
pub mod types;
pub mod utils;
