//! Core contract types: `AuditModule` trait, `AuditResult`, `Severity`,
//! `SkipReason` and `AuditError`.
//!
//! Design rules enforced here:
//! - audit modules are `Send + Sync` so the runner can parallelise them;
//! - every I/O failure is classified into a `SkipReason` instead of
//!   panicking — `PermissionDenied -> PrivilegeDenied`,
//!   `NotFound -> NotApplicable`;
//! - `AuditResult` is the single structured output unit (terminal + JSON).

use std::fmt;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::core::utils;

/// Severity of a finding, ordered weakest -> strongest so `AuditResult::raise`
/// can keep the most alarming level when merging.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    /// All variants, weakest first (used by the report summary).
    pub const ALL: [Severity; 5] = [
        Severity::Info,
        Severity::Low,
        Severity::Medium,
        Severity::High,
        Severity::Critical,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "Info",
            Severity::Low => "Low",
            Severity::Medium => "Medium",
            Severity::High => "High",
            Severity::Critical => "Critical",
        }
    }

    /// ANSI SGR prefix matching the linpeas palette:
    /// green -> cyan -> yellow -> red -> bold bright red.
    pub fn ansi(self) -> &'static str {
        match self {
            Severity::Info => "\x1b[32m",
            Severity::Low => "\x1b[36m",
            Severity::Medium => "\x1b[33m",
            Severity::High => "\x1b[31m",
            Severity::Critical => "\x1b[1;91m",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Why a check (or a whole module) produced no results.
///
/// This enum is part of the stable JSON schema; variants are classified by
/// the audit contract: `PermissionDenied -> PrivilegeDenied`,
/// `NotFound -> NotApplicable`, root-gated modules -> `RequiresRoot`,
/// distro-specific checks -> `UnsupportedPlatform`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum SkipReason {
    /// Module declares `requires_root = true` but the process is unprivileged.
    RequiresRoot,
    /// Reading the target failed with `PermissionDenied`.
    PrivilegeDenied { path: String },
    /// The target does not exist or the host has no such concept.
    NotApplicable { detail: String },
    /// The check only applies to another distro family (Debian/RHEL/Alpine/Arch).
    UnsupportedPlatform { detail: String },
}

impl fmt::Display for SkipReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SkipReason::RequiresRoot => f.write_str("requires root privileges"),
            SkipReason::PrivilegeDenied { path } => write!(f, "permission denied: {path}"),
            SkipReason::NotApplicable { detail } => write!(f, "not applicable: {detail}"),
            SkipReason::UnsupportedPlatform { detail } => {
                write!(f, "unsupported platform: {detail}")
            }
        }
    }
}

/// Classified error for fallible helpers. Audit modules convert these into
/// [`SkipReason`]s (see [`AuditError::skip_reason`]) and keep scanning —
/// they never propagate upwards and never panic.
#[derive(Debug, Error)]
pub enum AuditError {
    #[error("permission denied: {path}")]
    PermissionDenied { path: PathBuf },
    #[error("not found: {path}")]
    NotFound { path: PathBuf },
    #[error("{path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

impl AuditError {
    /// Wrap an I/O error with the path it occurred on, classifying the
    /// common `ErrorKind`s (`PermissionDenied`, `NotFound`).
    pub fn from_io(path: impl Into<PathBuf>, err: std::io::Error) -> Self {
        let path = path.into();
        match err.kind() {
            std::io::ErrorKind::PermissionDenied => AuditError::PermissionDenied { path },
            std::io::ErrorKind::NotFound => AuditError::NotFound { path },
            _ => AuditError::Io { path, source: err },
        }
    }

    /// Map the error onto the skip taxonomy.
    pub fn skip_reason(&self) -> SkipReason {
        match self {
            AuditError::PermissionDenied { path } => SkipReason::PrivilegeDenied {
                path: path.display().to_string(),
            },
            AuditError::NotFound { path } => SkipReason::NotApplicable {
                detail: format!("{}: not found", path.display()),
            },
            AuditError::Io { path, source } => SkipReason::NotApplicable {
                detail: format!("{}: {source}", path.display()),
            },
        }
    }
}

/// Structured output of a single audit check; one module emits one result
/// per logical check it performs. This is the unit printed to the terminal
/// and serialised with `--json` (stable ordering -> baseline diffing).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditResult {
    /// Logical grouping, e.g. "System", "SUID/SGID", "Users", "Network", "Cron".
    pub category: String,
    /// Short human-readable title.
    pub title: String,
    /// Highest severity among the findings (`Info` when nothing was found).
    pub severity: Severity,
    /// Concrete findings, one entry per interesting line/item.
    pub findings: Vec<String>,
    /// Set only when the check could not run at all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skip_reason: Option<SkipReason>,
}

impl AuditResult {
    /// New result with `Severity::Info` and no findings.
    pub fn new(category: impl Into<String>, title: impl Into<String>) -> Self {
        AuditResult {
            category: category.into(),
            title: title.into(),
            severity: Severity::Info,
            findings: Vec::new(),
            skip_reason: None,
        }
    }

    /// A result that records why it was skipped instead of findings.
    pub fn skipped(
        category: impl Into<String>,
        title: impl Into<String>,
        reason: SkipReason,
    ) -> Self {
        AuditResult {
            skip_reason: Some(reason),
            ..AuditResult::new(category, title)
        }
    }

    /// Append one finding line.
    pub fn push(&mut self, finding: impl Into<String>) -> &mut Self {
        self.findings.push(finding.into());
        self
    }

    /// Raise the severity when `s` outranks the current level.
    pub fn raise(&mut self, s: Severity) {
        if s > self.severity {
            self.severity = s;
        }
    }
}

/// The contract every audit module implements.
///
/// Implementations MUST be thread-safe (the runner executes them in
/// parallel), MUST NOT spawn processes in audit paths and MUST NOT panic on
/// I/O errors — failures degrade into [`SkipReason`]s.
pub trait AuditModule: Send + Sync {
    /// Stable identifier for `--only <id>` filtering (e.g. "files").
    fn id(&self) -> &'static str;

    /// True when meaningful results require euid 0. The default `run`
    /// implementation skips the module with [`SkipReason::RequiresRoot`]
    /// when the gate fails.
    fn requires_root(&self) -> bool {
        false
    }

    /// Execute every check of this module.
    fn audit(&self) -> Vec<AuditResult>;

    /// Runner entry point: applies the root gate, then delegates to
    /// [`AuditModule::audit`].
    fn run(&self) -> Vec<AuditResult> {
        if self.requires_root() && !utils::is_root() {
            vec![AuditResult::skipped(
                self.id(),
                self.id(),
                SkipReason::RequiresRoot,
            )]
        } else {
            self.audit()
        }
    }
}
