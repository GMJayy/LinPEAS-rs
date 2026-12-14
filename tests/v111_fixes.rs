use linpeas_rs::core::types::Severity;
use linpeas_rs::core::sensitive_keys::is_diagnostic_command;
use linpeas_rs::core::utils::PasswdEntry;
use linpeas_rs::modules::secrets::{
    classify_history_line, credential_leak_severity, format_history_finding,
    is_variable_reference, truncate_history_line, HistoryLineKind, SecretsModule,
};
use std::fs;
use tempfile::TempDir;

#[test]
fn diagnostic_commands_are_local_read() {
    assert!(is_diagnostic_command("gpg --list-secret-keys --keyid-format=LONG"));
    assert_eq!(
        classify_history_line("gpg --list-secret-keys --keyid-format=LONG"),
        HistoryLineKind::LocalRead
    );
    assert_eq!(
        classify_history_line("gpg --list-keys"),
        HistoryLineKind::LocalRead
    );
    assert_eq!(
        classify_history_line("ssh-add -l"),
        HistoryLineKind::LocalRead
    );
    assert_eq!(
        classify_history_line("keyctl show"),
        HistoryLineKind::LocalRead
    );
    assert_eq!(
        classify_history_line("openssl list -providers"),
        HistoryLineKind::LocalRead
    );
}

#[test]
fn variable_reference_downgraded_to_info_and_literal_stays_medium() {
    let var_line = r#"api("/api/register", {"username": a.user, "password": a.pw})"#;
    assert_eq!(classify_history_line(var_line), HistoryLineKind::CredentialLeak);
    assert_eq!(credential_leak_severity(var_line), Severity::Info);

    let lit_line = r#"curl --data-urlencode "password=attackerpass1" https://target/login"#;
    assert_eq!(classify_history_line(lit_line), HistoryLineKind::CredentialLeak);
    assert_eq!(credential_leak_severity(lit_line), Severity::Medium);

    assert!(is_variable_reference("a.pw"));
    assert!(is_variable_reference("self.password"));
    assert!(is_variable_reference("$PASSWORD"));
    assert!(is_variable_reference("${TOKEN}"));
    assert!(is_variable_reference("$pw"));
    assert!(!is_variable_reference("attackerpass1"));
    assert!(!is_variable_reference("ADMIN123"));
    assert!(!is_variable_reference("7xSxRBgyNxOdFtCgGaAiqPw"));
}

#[test]
fn scan_histories_variable_vs_literal_end_to_end() {
    let tmp = TempDir::new().unwrap();
    let hist = tmp.path().join(".bash_history");
    fs::write(
        &hist,
        concat!(
            "gpg --list-secret-keys --keyid-format=LONG\n",
            "api(\"/api/register\", {\"username\": a.user, \"password\": a.pw})\n",
        ),
    )
    .unwrap();

    let entry = PasswdEntry {
        name: "tester".to_string(),
        uid: 1000,
        gid: 1000,
        home: tmp.path().to_string_lossy().to_string(),
        shell: "/bin/bash".to_string(),
    };
    let res = SecretsModule::scan_histories_for(&[entry]);
    assert_eq!(res.severity, Severity::Info);
    let joined = res.findings.join("\n");
    assert!(!joined.contains("gpg --list-secret-keys"));
    assert!(joined.contains("a.pw"));
    assert!(joined.contains("(variable reference, not literal value)"));
}

#[test]
fn smart_truncation_extends_past_credential_plus_50_chars() {
    let prefix = "curl -X POST https://example.com/api ".repeat(28); // >1000 chars
    let secret = "7xSxRBgyNxOdFtCgGaAiqPwSuperSecretToken";
    let trailing_50 = "12345678901234567890123456789012345678901234567890";
    let extra = "ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ";
    let line = format!("{prefix}--api-token {secret} {trailing_50}{extra}");
    let out = truncate_history_line(&line);
    assert!(out.contains(secret), "secret was cut: {out}");
    assert!(out.contains(trailing_50), "50-char context was cut: {out}");
    assert!(out.contains("[truncated,"), "missing annotation: {out}");
    assert!(!out.contains(extra), "should truncate after +50 context");

    let non_cred = "echo ".to_string() + &"hello ".repeat(250);
    let out_non = truncate_history_line(&non_cred);
    assert!(out_non.contains("[truncated,"));
    assert!(out_non.len() < 1060);
}

#[test]
fn format_history_finding_includes_variable_note() {
    let var_line = r#"api("/api/register", {"username": a.user, "password": a.pw})"#;
    let out = format_history_finding(std::path::Path::new("/home/u/.bash_history"), var_line, 1);
    assert!(out.contains("(variable reference, not literal value)"));
}
