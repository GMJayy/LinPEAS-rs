use linpeas_rs::modules::secrets::{classify_history_line, format_history_finding, HistoryLineKind};

#[test]
fn credential_shown_raw() {
    let line = "wpscan --api-token 7xSxRBgyNxOdFtCgGaAiqPw --url https://t";
    assert_eq!(classify_history_line(line), HistoryLineKind::CredentialLeak);
    let out = format_history_finding(std::path::Path::new("/t"), line, 1);
    assert!(out.contains("7xSxRBgyNxOdFtCgGaAiqPw"));
    assert!(!out.contains("masked"));
    assert!(!out.contains('«'));
}

#[test]
fn password_shown_raw() {
    let line = r#"echo "PASSWORD : ADMIN123""#;
    let out = format_history_finding(std::path::Path::new("/t"), line, 1);
    assert!(out.contains("ADMIN123"));
}

#[test]
fn bearer_shown_raw() {
    let line = r#"curl -H "Authorization: Bearer sk-hc-v1-abc""#;
    let out = format_history_finding(std::path::Path::new("/t"), line, 1);
    assert!(out.contains("sk-hc-v1-abc"));
}

#[test]
fn dedup_preserved() {
    let out = format_history_finding(std::path::Path::new("/t"), "cat /etc/passwd", 2);
    assert!(out.contains("(2 occurrences)"));
}

#[test]
fn long_line_truncated() {
    let line = "x".repeat(2000);
    let out = format_history_finding(std::path::Path::new("/t"), &line, 1);
    assert!(out.contains("[truncated"));
}

#[test]
fn short_line_not_truncated() {
    let out = format_history_finding(std::path::Path::new("/t"), "echo hi", 1);
    assert!(!out.contains("[truncated"));
}
