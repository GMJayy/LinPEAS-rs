use linpeas_rs::core::utils::{self, PasswdEntry};
use linpeas_rs::modules::secrets::{
    classify_history_line, dedupe_history, format_history_finding, format_warning_header,
    truncate_history_line, HistoryLineKind, SecretsModule,
};

fn run_scanner_with_history_fixture(history_content: &str) -> String {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join(".zsh_history"), history_content).unwrap();
    let entries = vec![PasswdEntry {
        name: "ctfuser".to_string(),
        uid: utils::euid(),
        gid: 0,
        home: tmp.path().display().to_string(),
        shell: "/bin/bash".to_string(),
    }];
    let res = SecretsModule::scan_histories_for(&entries);
    let warning = format_warning_header(&[res.clone()], false);
    format!("{warning}\n{}", res.findings.join("\n"))
}

#[test]
fn credential_shown_raw_in_output() {
    let line = r#"wpscan --api-token 7xSxRBgyNxOdFtCgGaAiqPw --url https://target"#;
    let kind = classify_history_line(line);
    assert_eq!(kind, HistoryLineKind::CredentialLeak);

    let formatted = format_history_finding(&truncate_history_line(line), 1);
    assert!(
        formatted.contains("7xSxRBgyNxOdFtCgGaAiqPw"),
        "raw token must appear in output: {formatted}"
    );
    assert!(
        !formatted.contains("masked"),
        "output must not contain 'masked': {formatted}"
    );
    assert!(
        !formatted.contains('«'),
        "output must not contain masking brackets: {formatted}"
    );
}

#[test]
fn password_shown_raw() {
    let line = r#"echo "PASSWORD : ADMIN123""#;
    let out = run_scanner_with_history_fixture(&format!("{line}\n"));
    assert!(out.contains("ADMIN123"), "raw password missing: {out}");
    assert!(!out.contains("masked"), "must not be masked: {out}");
    assert!(!out.contains('«'), "must not contain «: {out}");
}

#[test]
fn bearer_token_shown_raw() {
    let line = r#"curl -H "Authorization: Bearer sk-hc-v1-abc123def456""#;
    let out = run_scanner_with_history_fixture(&format!("{line}\n"));
    assert!(
        out.contains("sk-hc-v1-abc123def456"),
        "raw bearer token missing: {out}"
    );
    assert!(!out.contains('«'), "must not contain «: {out}");
}

#[test]
fn deduplication_preserved() {
    let lines = vec![
        "/home/jayy/.bash_history: cat /etc/passwd".to_string(),
        "/home/jayy/.bash_history: cat /etc/passwd".to_string(),
    ];
    let deduped = dedupe_history(lines);
    assert_eq!(deduped.len(), 1);
    assert_eq!(deduped[0].1, 2);
    let formatted = format_history_finding(&deduped[0].0, deduped[0].1);
    assert!(formatted.contains("(2 occurrences)"), "{formatted}");
}

#[test]
fn warning_header_present_when_credentials_found() {
    let output = run_scanner_with_history_fixture("export PASSWORD=secret123\n");
    assert!(
        output.contains("OUTPUT CONTAINS RAW CREDENTIALS"),
        "missing warning header:\n{output}"
    );
}

#[test]
fn no_warning_when_no_credentials() {
    let output = run_scanner_with_history_fixture("ls -la\n");
    assert!(
        output.contains("safe to share") && !output.contains("CONTAINS RAW"),
        "unexpected warning header:\n{output}"
    );
}
