use linpeas_rs::core::sensitive_keys::is_credential_key;
use linpeas_rs::modules::secrets::{classify_history_line, HistoryLineKind};

#[test]
fn max_tokens_excluded() {
    assert!(!is_credential_key("max_tokens"));
    assert!(!is_credential_key("\"max_tokens\""));
}

#[test]
fn real_credentials_included() {
    assert!(is_credential_key("--api-token"));
    assert!(is_credential_key("Authorization"));
    assert!(is_credential_key("password"));
    assert!(is_credential_key("secret"));
}

#[test]
fn history_max_tokens_not_flagged() {
    let line = r#""max_tokens": 1024,"#;
    let result = classify_history_line(line);
    assert!(matches!(
        result,
        HistoryLineKind::Irrelevant | HistoryLineKind::LocalRead
    ));
}
