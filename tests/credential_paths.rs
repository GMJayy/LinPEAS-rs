use linpeas_rs::modules::files::is_excluded_from_credential_detection;
use std::path::Path;

#[test]
fn apparmor_profile_not_credential() {
    assert!(is_excluded_from_credential_detection(Path::new(
        "/etc/apparmor.d/1password"
    )));
    assert!(is_excluded_from_credential_detection(Path::new(
        "/etc/apparmor.d/usr.bin.firefox"
    )));
}

#[test]
fn ppp_secrets_not_excluded() {
    assert!(!is_excluded_from_credential_detection(Path::new(
        "/etc/ppp/pap-secrets"
    )));
    assert!(!is_excluded_from_credential_detection(Path::new(
        "/etc/ppp/chap-secrets"
    )));
}

#[test]
fn ssh_keys_not_excluded() {
    assert!(!is_excluded_from_credential_detection(Path::new(
        "/home/user/.ssh/id_rsa"
    )));
}
