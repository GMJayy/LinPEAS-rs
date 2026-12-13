//! Library facade for linpeas-rs.
//!
//! Exposes the audit modules and core building blocks so integration tests
//! (and future front-ends) can drive the EXACT same code paths as the CLI
//! binary — the scanner logic lives here; `main.rs` is only the terminal
//! front-end (arg parsing, parallel runner, rendering).
//!
//! Contract (unchanged since 0.1.0):
//! - audit paths never spawn processes: /proc, /sys and /etc are read
//!   directly via std/libc-level APIs;
//! - every I/O failure degrades into a `SkipReason` — nothing panics on
//!   unreadable files;
//! - strictly READ-ONLY: nothing is ever written to the audited system.

pub mod core;
pub mod modules;
