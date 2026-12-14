use linpeas_rs::modules::secrets::{classify_history_line, dedupe_history, HistoryLineKind};

#[test]
fn cat_etc_passwd_is_local_read() {
    assert_eq!(
        classify_history_line("cat ../../../../../../../etc/passwd"),
        HistoryLineKind::LocalRead
    );
}

#[test]
fn cat_etc_shadow_is_sensitive() {
    assert_eq!(
        classify_history_line("cat /etc/shadow"),
        HistoryLineKind::SensitiveFileRead
    );
}

#[test]
fn cat_credential_txt_is_local_read() {
    assert_eq!(
        classify_history_line("cat credential.txt | tail -n 1"),
        HistoryLineKind::LocalRead
    );
}

#[test]
fn curl_bearer_is_leak() {
    assert_eq!(
        classify_history_line("curl -H 'Authorization: Bearer abc123'"),
        HistoryLineKind::CredentialLeak
    );
}

#[test]
fn wpscan_api_token_is_leak() {
    assert_eq!(
        classify_history_line("wpscan --api-token 7xSxRBgy --url https://target"),
        HistoryLineKind::CredentialLeak
    );
}

#[test]
fn duplicate_lines_deduplicated() {
    let lines = vec![
        "cat /etc/passwd".to_string(),
        "cat /etc/passwd".to_string(),
        "cat /etc/passwd".to_string(),
    ];
    let deduped = dedupe_history(lines);
    assert_eq!(deduped.len(), 1);
    assert_eq!(deduped[0].1, 3);
}
