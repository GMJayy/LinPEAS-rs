//! PPP-style credential file evidence (triage round 6, P2-B).
//!
//! Existence, size and readability are three different claims:
//! - empty file            → Info, "present but empty"
//! - comment-only file     → Info, "present, only comments"
//! - readable, non-empty   → Medium escalation + bare path
//! - unreadable, non-empty → Medium escalation + byte count from stat()

use linpeas_rs::modules::files::{classify_credential_file, render_credential_file};

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/ppp")
        .join(name)
}

#[test]
fn fixture_files_show_all_three_states() {
    // empty → Info with the explicit "not a leak" claim
    let (line, escalate) = render_credential_file(&classify_credential_file(&fixture("empty_secrets")));
    assert!(!escalate, "{line}");
    assert!(
        line.ends_with("present but empty — not a credential leak"),
        "{line}"
    );

    // comment-only → Info, heuristic over a readable prefix
    let (line, escalate) =
        render_credential_file(&classify_credential_file(&fixture("comments_only_secrets")));
    assert!(!escalate, "{line}");
    assert!(line.contains("present, only comments"), "{line}");

    // readable, non-empty → escalates (actual exposed credentials)
    let (line, escalate) =
        render_credential_file(&classify_credential_file(&fixture("entries_secrets")));
    assert!(escalate, "readable non-empty credential file must escalate: {line}");
    assert_eq!(line, fixture("entries_secrets").display().to_string());
}

/// The P2-B field case: /etc/ppp/pap-secrets is unreadable to the auditor
/// but stat() still reports its size — non-empty must escalate to Medium
/// with verifiable byte evidence.
#[test]
fn unreadable_non_empty_escalates_with_size_evidence() {
    let tmp = tempfile::tempdir().unwrap();
    let f = tmp.path().join("pap-secrets");
    fs::write(&f, b"\"u1\" * \"p1\" *\n\"u2\" * \"p2\" *\n").unwrap();
    let mut perms = fs::metadata(&f).unwrap().permissions();
    perms.set_mode(0o000);
    fs::set_permissions(&f, perms).unwrap();

    let ev = classify_credential_file(&f);
    let (line, escalate) = render_credential_file(&ev);
    assert!(escalate, "unreadable non-empty must escalate: {line}");
    assert!(
        line.contains("28 bytes, non-empty (unreadable — contents unverified)"),
        "{line}"
    );

    // restore so tempdir drop can remove it
    let mut perms = fs::metadata(&f).unwrap().permissions();
    perms.set_mode(0o600);
    fs::set_permissions(&f, perms).unwrap();
}

/// stat failing entirely (path removed mid-scan) must not fabricate a size
/// claim — "size unverified" stays Info (principle 5: negative claims need
/// coverage evidence, never invented numbers).
#[test]
fn size_unverified_stays_info() {
    let tmp = tempfile::tempdir().unwrap();
    let f = tmp.path().join("vanished-secrets");
    let (line, escalate) = render_credential_file(&classify_credential_file(&f));
    assert!(!escalate, "{line}");
    assert!(line.contains("size unverified"), "{line}");
}
