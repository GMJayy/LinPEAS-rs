//! Redaction unit contract (triage round 6).
//!
//! These tests are the MASKING CONTRACT: any change to the redaction
//! engine must keep them green. The expected lengths are the TRUE value
//! lengths after edge trimming (P2-A) — the masker never inflates or
//! deflates the count.

use linpeas_rs::core::redaction::mask_line;

fn assert_mask(input: &str, expected: &str) {
    assert_eq!(mask_line(input), expected, "input: {input:?}");
}

fn assert_no_mask(input: &str) {
    assert_eq!(mask_line(input), input, "over-masked: {input:?}");
}

#[test]
fn mask_preserves_length_approximately() {
    assert_mask("PASSWORD : ADMIN123", "PASSWORD : «8 chars masked»");
    // Trailing `=` runs are line decoration, not value (P2-A).
    assert_mask("PASSWORD : ADMIN123====", "PASSWORD : «8 chars masked»====");
    assert_mask(
        "--api-token 7xSxRBgyNxOdFtCgGaAiqPw7bG9IUquR9jbgWS1Bn3c",
        "--api-token «43 chars masked»",
    );
    // The P2-A field evidence: 89-char over-mask reduced to the real value.
    assert_mask(
        "echo \"=======PASSWORD : ADMIN123====================\" | base64",
        "echo \"=======PASSWORD : «8 chars masked»====================\" | base64",
    );
}

#[test]
fn no_mask_for_non_credentials() {
    assert_no_mask("-H 'Host: zandero.my.id'");
    assert_no_mask("--data-urlencode 'action=csco_ajax_load_more'");
    assert_no_mask("'max_tokens': 1024");
    assert_no_mask("'model': 'gpt-4'");
    assert_no_mask("--user-agent Mozilla/5.0");
    assert_no_mask("username=jayy");
    assert_no_mask("tokenizer=gpt2");
}

#[test]
fn low_entropy_flag_not_masked() {
    // Edge case from fixture_08: a flag word after a credential flag is
    // kept visible and annotated, never silently masked.
    let out = mask_line("wpscan --api-token no-bannner --force");
    assert!(
        out.contains("no-bannner") || out.contains("low-entropy"),
        "value must stay visible or be annotated: {out}"
    );
    assert!(
        out.contains("low-entropy value, possibly not a secret: no-bannner"),
        "explicit annotation required: {out}"
    );
}

#[test]
fn bearer_and_query_params_mask_with_true_lengths() {
    assert_mask("Authorization: Bearer xxx", "Authorization: Bearer «3 chars masked»");
    // eyJhbGc is 7 chars — fixture_04 contract.
    assert_mask(
        "curl \"https://example.com/?token=eyJhbGc\"",
        "curl \"https://example.com/?token=«7 chars masked»\"",
    );
    // fixture_02: supersecret123 is 14 chars (spec text said 15 — a
    // miscount; the masker reports the true length).
    assert_mask("export PASSWORD=supersecret123", "export PASSWORD=«14 chars masked»");
}

#[test]
fn multi_equal_masks_everything_after_the_first() {
    assert_mask("password=pass=word", "password=«9 chars masked»");
}
