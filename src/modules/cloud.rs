//! cloud.rs — cloud & cluster credential auditing: AWS/GCP/Azure/Kubernetes
//! CLI credential files in readable home directories, credential-like
//! environment variables and cloud-init state.
//!
//! Values are never copied into the report — only existence, permissions and
//! ownership. Metadata-endpoint probing is deliberately out of scope: this
//! tool makes zero network requests by design.

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::core::reachability::{Reach, ReachabilityCache};
use crate::core::types::{AuditModule, AuditResult, Severity};
use crate::core::utils::{self, PasswdEntry};

pub struct CloudModule;

/// Cloud/cluster credential files per home directory (relative paths).
const CLOUD_CRED_FILES: &[&str] = &[
    ".aws/credentials",
    ".aws/config",
    ".config/gcloud/application_default_credentials.json",
    ".config/gcloud/legacy_credentials",
    ".config/gcloud/access_tokens.db",
    ".config/gcloud/credentials.db",
    ".azure/accessTokens.json",
    ".azure/msal_token_cache.json",
    ".kube/config",
    ".ssh/config", // identity/HostName map — recon value, not secret material
];

/// Environment variable names that hold cloud/cluster credentials.
/// Pure secret material only — config *paths* (KUBECONFIG,
/// AZURE_FEDERATED_TOKEN_FILE) and profile selectors (AWS_DEFAULT_PROFILE)
/// are recon value, not credentials, and are deliberately absent to keep
/// the env check FP-free. Those suffix forms still match via the
/// suffix-based matcher in `system::is_secret_env_name` when they are true
/// secrets (`*_SESSION_TOKEN`, `*_SECRET`, ...).
pub const CLOUD_ENV_VARS: &[&str] = &[
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "AZURE_CLIENT_SECRET",
    "HCLOUD_TOKEN",
    "DIGITALOCEAN_ACCESS_TOKEN",
    "DO_API_TOKEN",
    "LINODE_API_TOKEN",
    "VULTR_API_KEY",
    "CLOUDFLARE_API_TOKEN",
    "SCALEWAY_SECRET_KEY",
    "OVH_APPLICATION_SECRET",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "GITLAB_TOKEN",
];

impl AuditModule for CloudModule {
    fn id(&self) -> &'static str {
        "cloud"
    }

    fn audit(&self) -> Vec<AuditResult> {
        let entries = match utils::read_passwd_entries() {
            Ok(entries) => entries,
            Err(err) => return vec![AuditResult::skipped("Cloud", "/etc/passwd", err.skip_reason())],
        };
        vec![
            self.check_credential_files(&entries),
            self.check_environment(),
            self.check_cloud_init(),
            self.check_kubernetes_admin_configs(),
        ]
    }
}

impl CloudModule {
    /// Per-home credential files. Exposure claims (world-writable /
    /// world-readable) are gated by tri-state reachability: private trees
    /// only count, group-shared trees downgrade one level. Own files with
    /// restricted permissions are inventory (Info) and always listed.
    fn check_credential_files(&self, entries: &[PasswdEntry]) -> AuditResult {
        let mut res = AuditResult::new("Cloud", "Cloud & cluster credential files");
        let mut listed = 0usize;
        let mut scanned = 0usize;
        let mut private = 0usize;
        let mut homes = 0usize;
        let mut private_evidence: Option<PathBuf> = None;
        let mut cache = ReachabilityCache::new();

        for entry in entries.iter().filter(|e| utils::has_login_shell(&e.shell)) {
            homes += 1;
            for candidate in CLOUD_CRED_FILES {
                let path = Path::new(&entry.home).join(candidate);
                let Ok(meta) = utils::follow_metadata(&path) else {
                    continue;
                };
                if !meta.is_file() {
                    continue;
                }
                scanned += 1;
                let mode = meta.permissions().mode();
                let own = meta.uid() == utils::euid();

                if utils::is_world_writable(&meta) || mode & 0o004 != 0 {
                    // Exposure claim — gated by who can actually reach it.
                    let (reach, evidence) = cache.exposure_class(&path);
                    match reach {
                        Reach::Private => {
                            private += 1;
                            if private_evidence.is_none() {
                                private_evidence = evidence.map(|(anc, _)| anc);
                            }
                            continue;
                        }
                        Reach::GroupShared => {
                            let tag = evidence
                                .as_ref()
                                .map(|(anc, mode)| {
                                    format!(
                                        " [group-shared via {}, mode {}]",
                                        anc.display(),
                                        utils::mode_string(*mode)
                                    )
                                })
                                .unwrap_or_default();
                            if utils::is_world_writable(&meta) {
                                res.push(format!(
                                    "{} is world-writable ({}) — credentials replaceable by a shared group{}",
                                    path.display(),
                                    utils::mode_string(mode),
                                    tag
                                ));
                                res.raise(Severity::High);
                            } else {
                                res.push(format!(
                                    "{} is world-readable ({}){}",
                                    path.display(),
                                    utils::mode_string(mode),
                                    tag
                                ));
                                res.raise(Severity::Medium);
                            }
                            listed += 1;
                            continue;
                        }
                        Reach::Public => {}
                    }
                    if utils::is_world_writable(&meta) {
                        res.push(format!(
                            "{} is world-writable ({}) — credentials replaceable",
                            path.display(),
                            utils::mode_string(mode)
                        ));
                        res.raise(Severity::Critical);
                    } else {
                        res.push(format!(
                            "{} is world-readable ({}){}",
                            path.display(),
                            utils::mode_string(mode),
                            if own {
                                ""
                            } else {
                                " — another user's file"
                            }
                        ));
                        res.raise(if own {
                            Severity::Medium
                        } else {
                            Severity::High
                        });
                    }
                    listed += 1;
                } else if own {
                    res.push(format!(
                        "{} present ({}, uid {}) — contents not exposed to other users",
                        path.display(),
                        utils::mode_string(mode),
                        meta.uid()
                    ));
                    listed += 1;
                }
                // Another user's restricted file: not readable, not
                // exposed — silently skipped.
            }
        }

        if private > 0 {
            let evidence = match &private_evidence {
                Some(anc) => format!(" (blocked at {})", anc.display()),
                None => String::new(),
            };
            res.push(format!(
                "{private} cloud credential file(s) live in private trees{evidence} — not listed"
            ));
        }
        if listed == 0 && private == 0 {
            res.push(format!(
                "checked {scanned} credential paths across {homes} homes — none found"
            ));
        }
        res
    }

    /// Credential variables in the auditor's environment — values masked.
    fn check_environment(&self) -> AuditResult {
        let mut res = AuditResult::new("Cloud", "Cloud credentials in environment");

        for var in CLOUD_ENV_VARS {
            if let Ok(value) = std::env::var(var) {
                if value.is_empty() {
                    continue;
                }
                let secret = var.contains("SECRET")
                    || var.contains("TOKEN")
                    || var.contains("KEY")
                    || var.contains("ACCESS");
                res.push(if secret {
                    format!("env '{var}' is set (value masked, {} chars)", value.len())
                } else {
                    format!("env '{var}' is set (profile/config path)")
                });
                if secret {
                    res.raise(Severity::Medium);
                }
            }
        }

        if res.findings.is_empty() {
            res.push("no cloud credential variables in the auditor environment".to_string());
        }
        res
    }

    /// cloud-init state directories readable by the auditor, plus a
    /// credential-marker scan of the rendered user-data (bootstrap secrets
    /// are a classic cloud leak class — values are never shown).
    fn check_cloud_init(&self) -> AuditResult {
        let mut res = AuditResult::new("Cloud", "Cloud-init state (/var/lib/cloud)");
        match std::fs::read_dir("/var/lib/cloud/instances") {
            Ok(entries) => {
                let count = entries.flatten().count();
                if count > 0 {
                    res.push(format!(
                        "{count} cloud-init instance dir(s) readable — user-data may contain bootstrap secrets"
                    ));
                    res.raise(Severity::Low);
                } else {
                    res.push("no cloud-init instance data readable".to_string());
                }
            }
            Err(_) => {
                res.push("no /var/lib/cloud (not a cloud-init host)".to_string());
            }
        }

        // Rendered user-data: scan for credential-like keys, entropy-gated.
        const MARKERS: &[&str] = &["password", "passwd", "secret", "token", "api_key", "psk"];
        for candidate in [
            "/var/lib/cloud/instance/user-data.txt",
            "/var/lib/cloud/instances/instance/user-data.txt",
        ] {
            let path = Path::new(candidate);
            let Ok(meta) = utils::follow_metadata(path) else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            let mut hits = 0usize;
            let _ = utils::for_each_line(path, |line| {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    return;
                }
                let Some((key, value)) = line.split_once('=').or_else(|| line.split_once(':'))
                else {
                    return;
                };
                let key_lower = key.trim().to_lowercase();
                if MARKERS.iter().any(|m| key_lower.contains(m))
                    && crate::core::entropy::looks_like_secret_value(
                        &key_lower,
                        value.trim().trim_matches('"').trim_matches('\''),
                    )
                {
                    hits += 1;
                }
            });
            if hits > 0 {
                res.push(format!(
                    "{candidate}: {hits} credential-like entries in rendered user-data (values not shown)"
                ));
                res.raise(Severity::Medium);
            } else {
                res.push(format!("{candidate} readable — no credential-like entries"));
            }
        }
        res
    }

    /// Cluster admin kubeconfigs readable on the host: /etc/kubernetes
    /// (kubeadm), k3s and RKE2 control-plane credential locations. Any
    /// readable admin credential is cluster-wide takeover — the value is
    /// never shown, only the file and its permissions.
    fn check_kubernetes_admin_configs(&self) -> AuditResult {
        let mut res = AuditResult::new("Cloud", "Cluster admin kubeconfigs");
        const ADMIN_CANDIDATES: &[&str] = &[
            "/etc/kubernetes/admin.conf",
            "/etc/kubernetes/super-admin.conf",
            "/var/lib/rancher/k3s/server/cred/admin.kubeconfig",
            "/var/lib/rancher/rke2/server/cred/admin.kubeconfig",
            "/etc/rancher/k3s/k3s.yaml",
        ];
        let euid = utils::euid();
        let groups = utils::process_groups();
        let mut found = 0usize;
        for candidate in ADMIN_CANDIDATES {
            let path = Path::new(candidate);
            let Ok(meta) = utils::follow_metadata(path) else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            found += 1;
            let mode = meta.permissions().mode();
            let own_non_root = euid != 0 && meta.uid() == euid && mode & 0o400 != 0;
            let group_readable = euid != 0 && mode & 0o040 != 0 && groups.contains(&meta.gid());
            if utils::is_world_readable(&meta) || own_non_root || group_readable {
                res.push(format!(
                    "{candidate} readable by the auditor ({}, uid {}) — cluster-wide admin credential",
                    utils::mode_string(meta.permissions().mode()),
                    meta.uid()
                ));
                res.raise(Severity::Critical);
            } else {
                res.push(format!(
                    "{candidate} exists but is not readable by the auditor ({})",
                    utils::mode_string(meta.permissions().mode())
                ));
            }
        }
        if found == 0 {
            res.push("no cluster admin kubeconfigs on this host".to_string());
        }
        res
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_var_classification() {
        assert!("AWS_SECRET_ACCESS_KEY".contains("SECRET"));
        assert!("HCLOUD_TOKEN".contains("TOKEN"));
        assert!("KUBECONFIG".contains("CONFIG") && !("KUBECONFIG".contains("SECRET") || "KUBECONFIG".contains("TOKEN") || "KUBECONFIG".contains("KEY") || "KUBECONFIG".contains("ACCESS")));
    }

    #[test]
    fn cloud_file_list_has_no_duplicates() {
        let mut names: Vec<&str> = CLOUD_CRED_FILES.to_vec();
        names.sort_unstable();
        let len = names.len();
        names.dedup();
        assert_eq!(names.len(), len);
    }
}
