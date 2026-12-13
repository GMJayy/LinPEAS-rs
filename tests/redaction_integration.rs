//! Integration contract for the redaction pipeline (triage round 6, P3-D).
//!
//! Two layers:
//! 1. MASK-LAYER CONTRACT: every fixture line goes through `mask_line` —
//!    the exact masking function the history scanner renders with. These
//!    assertions are the gate every future redaction change must pass.
//! 2. END-TO-END: the fixture corpus becomes a real `.zsh_history` scanned
//!    by the CLI's own history check (`SecretsModule::scan_histories_for`)
//!    — marker gating, the file-name FP filter and masking all run in the
//!    true production pipeline.
//!
//! Expected lengths are TRUE value lengths after edge trimming (P2-A);
//! where the triage spec miscounted (15 vs 14), the masker's true count
//! wins and the discrepancy is documented inline.

use linpeas_rs::core::redaction::mask_line;
use linpeas_rs::core::utils::{self, PasswdEntry};
use linpeas_rs::modules::secrets::SecretsModule;

use std::path::PathBuf;

fn fixture(name: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/history")
        .join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("fixture {name}: {e}"))
        .trim_end_matches('\n')
        .to_string()
}

fn masked_fixture(name: &str) -> String {
    mask_line(&fixture(name))
}

#[test]
fn fixture_01_password_spaces_is_masked_at_true_length() {
    let out = masked_fixture("fixture_01_password_spaces.txt");
    assert!(!out.contains("ADMIN123"), "leaked: {out}");
    assert!(out.contains("PASSWORD : «8 chars masked»"), "{out}");
}

#[test]
fn fixture_02_export_password_is_masked() {
    let out = masked_fixture("fixture_02_password_eq.txt");
    assert!(!out.contains("supersecret123"), "leaked: {out}");
    // supersecret123 = 14 chars; the spec text said 15 — the masker
    // reports the true length.
    assert!(out.contains("PASSWORD=«14 chars masked»"), "{out}");
}

#[test]
fn fixture_03_bearer_token_masked_header_stays_visible() {
    let out = masked_fixture("fixture_03_token_bearer.txt");
    assert!(!out.contains("sk-hc-v1-abc123def456"), "leaked: {out}");
    assert!(out.contains("Authorization: Bearer «21 chars masked»"), "{out}");
}

#[test]
fn fixture_04_url_query_token_is_masked() {
    let out = masked_fixture("fixture_04_url_token.txt");
    assert!(!out.contains("eyJhbGc"), "leaked: {out}");
    assert!(out.contains("?token=«7 chars masked»"), "{out}");
}

#[test]
fn fixture_05_host_header_stays_intact() {
    let raw = fixture("fixture_05_host_header.txt");
    let out = masked_fixture("fixture_05_host_header.txt");
    assert!(out.contains("Host: example.com"), "over-masked: {out}");
    assert_eq!(out, raw, "line must be completely untouched");
}

#[test]
fn fixture_06_json_config_only_api_key_is_masked() {
    let out = masked_fixture("fixture_06_json_config.txt");
    assert!(!out.contains("xyz123"), "leaked: {out}");
    assert!(out.contains("\"api_key\": \"«6 chars masked»\""), "{out}");
    assert!(out.contains("\"model\": \"gpt-4\""), "over-masked: {out}");
    assert!(out.contains("\"max_tokens\": 1024"), "over-masked: {out}");
}

#[test]
fn fixture_07_flag_value_is_masked() {
    let out = masked_fixture("fixture_07_flag_value.txt");
    assert!(!out.contains("7xSxRBgy"), "leaked: {out}");
    assert!(out.contains("«8 chars masked»"), "{out}");
}

#[test]
fn fixture_08_typo_flag_stays_visible_with_annotation() {
    let out = masked_fixture("fixture_08_typo_flag.txt");
    assert!(out.contains("no-bannner"), "value must stay visible: {out}");
    assert!(
        out.contains("low-entropy value, possibly not a secret"),
        "explicit annotation required: {out}"
    );
}

#[test]
fn fixture_09_trailing_punctuation_is_not_masked() {
    let out = masked_fixture("fixture_09_trailing_punct.txt");
    assert!(!out.contains("ADMIN123"), "leaked: {out}");
    assert!(
        out.contains("PASSWORD : «8 chars masked»===================="),
        "decoration must stay visible after the mask: {out}"
    );
}

/// End-to-end: the fixture corpus becomes a real `.zsh_history` scanned by
/// the CLI's own history check. Marker-gated lines run through the capture
/// filter and masker exactly like production output; non-marker lines are
/// absent by design (the history scanner only lists marker-bearing lines).
#[test]
fn end_to_end_history_scan_never_prints_secret_values() {
    let tmp = tempfile::tempdir().unwrap();
    let mut history = String::new();
    for name in [
        "fixture_01_password_spaces.txt",
        "fixture_02_password_eq.txt",
        "fixture_03_token_bearer.txt",
        "fixture_04_url_token.txt",
        "fixture_05_host_header.txt",
        "fixture_06_json_config.txt",
        "fixture_07_flag_value.txt",
        "fixture_08_typo_flag.txt",
    ] {
        history.push_str(&fixture(name));
        history.push('\n');
    }
    std::fs::write(tmp.path().join(".zsh_history"), &history).unwrap();

    let entries = vec![PasswdEntry {
        name: "fixtureuser".to_string(),
        uid: utils::euid(),
        gid: 0,
        home: tmp.path().display().to_string(),
        shell: "/bin/bash".to_string(),
    }];
    let res = SecretsModule::scan_histories_for(&entries);
    let full = res.findings.join("\n");

    for forbidden in [
        "ADMIN123",
        "supersecret123",
        "sk-hc-v1-abc123def456",
        "eyJhbGc",
        "7xSxRBgy",
    ] {
        assert!(!full.contains(forbidden), "leaked {forbidden} in:\n{full}");
    }
    assert!(full.contains("PASSWORD : «8 chars masked»"), "{full}");
    assert!(full.contains("PASSWORD=«14 chars masked»"), "{full}");
    assert!(full.contains("Authorization: Bearer «21 chars masked»"), "{full}");
    assert!(full.contains("?token=«7 chars masked»"), "{full}");
    assert!(full.contains("low-entropy value, possibly not a secret"), "{full}");
    // Host-only line carries no marker — the history scanner does not list
    // it (the mask-layer contract above covers its intactness).
    assert!(!full.contains("Host: example.com"), "{full}");
}
