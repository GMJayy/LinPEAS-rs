//! containers.rs — container runtime auditing: are we inside a container,
//! which runtime sockets are exposed, and does group membership hand out
//! root-equivalent container control.
//!
//! All checks are filesystem/procfs reads — no `docker`/`podman`/`lxc`
//! forks, no network probes.

use std::collections::HashSet;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

use crate::core::types::{AuditModule, AuditResult, Severity, SkipReason};
use crate::core::utils;

pub struct ContainersModule;

/// Unix sockets that grant access to a container runtime.
const RUNTIME_SOCKETS: &[&str] = &[
    "/var/run/docker.sock",
    "/run/docker.sock",
    "/run/containerd/containerd.sock",
    "/run/crio/crio.sock",
    "/run/podman/podman.sock",
    "/var/run/lxd.sock",
    "/var/lib/lxd/unix.socket",
    "/var/snap/lxd/common/lxd/unix.socket",
    "/run/incus/incus.sock",
];

/// Groups whose membership is equivalent to root on container hosts.
const ROOT_EQUIVALENT_GROUPS: &[&str] = &["docker", "lxd", "incus-admin"];

impl AuditModule for ContainersModule {
    fn id(&self) -> &'static str {
        "containers"
    }

    fn audit(&self) -> Vec<AuditResult> {
        vec![
            self.check_runtime_context(),
            self.check_runtime_sockets(),
            self.check_root_equivalent_groups(),
            self.check_daemon_tcp(),
            self.check_kubernetes_serviceaccount(),
            self.check_privileged_capabilities(),
            self.check_lxc_guests(),
        ]
    }
}

impl ContainersModule {
    /// Is the auditor itself running inside a container?
    fn check_runtime_context(&self) -> AuditResult {
        let mut res = AuditResult::new("Containers", "Container runtime context");

        if Path::new("/.dockerenv").exists() {
            res.push("/.dockerenv present — running inside a Docker container".to_string());
        }
        if Path::new("/run/.containerenv").exists() {
            res.push("/run/.containerenv present — running inside a Podman container".to_string());
        }

        let mut cgroup_hint = String::new();
        let _ = utils::for_each_line(Path::new("/proc/1/cgroup"), |line| {
            for runtime in ["docker", "lxc", "kubepods", "containerd", "podman", "libpod"] {
                if line.contains(runtime) && !cgroup_hint.contains(runtime) {
                    if !cgroup_hint.is_empty() {
                        cgroup_hint.push_str(", ");
                    }
                    cgroup_hint.push_str(runtime);
                }
            }
        });
        if !cgroup_hint.is_empty() {
            res.push(format!("pid 1 cgroup indicates container runtime: {cgroup_hint}"));
        }

        // Overlayfs root — container or live system.
        let _ = utils::for_each_line(Path::new("/proc/self/mountinfo"), |line| {
            if line.contains(" - overlay ") && !cgroup_hint.is_empty() {
                res.push("root filesystem on overlayfs — consistent with a container".to_string());
            }
        });

        if res.findings.is_empty() {
            res.push("no container runtime indicators — running on the host".to_string());
        }
        res
    }

    /// Runtime sockets: writable -> critical; group-accessible -> high
    /// (docker group membership); otherwise a plain info line.
    fn check_runtime_sockets(&self) -> AuditResult {
        let mut res = AuditResult::new("Containers", "Container runtime unix sockets");
        let euid = utils::euid();
        let groups = utils::process_groups();
        let mut seen_inodes: HashSet<(u64, u64)> = HashSet::new();
        let mut found = 0usize;

        for socket in RUNTIME_SOCKETS {
            let path = Path::new(socket);
            let meta = match utils::follow_metadata(path) {
                Ok(meta) => meta,
                Err(_) => continue,
            };
            if !seen_inodes.insert((meta.dev(), meta.ino())) {
                continue; // /var/run -> /run symlink alias of an already-checked socket
            }
            found += 1;
            let mode = meta.permissions().mode();
            let group_writable = utils::auditor_group_writable(mode, meta.gid(), &groups, euid);
            // Group READ is 0o040 — 0o010 is group execute, which unix
            // sockets never carry (`docker.sock` is 0660/0666).
            let group_readable = euid != 0 && mode & 0o040 != 0 && groups.contains(&meta.gid());

            if utils::is_world_writable(&meta) || group_writable {
                res.push(format!(
                    "{socket} is writable by the auditor ({}) — container runtime gives root",
                    utils::mode_string(mode)
                ));
                res.raise(Severity::Critical);
            } else if group_readable {
                let owner_group = utils::group_name(meta.gid())
                    .unwrap_or_else(|| format!("gid {}", meta.gid()));
                res.push(format!(
                    "{socket} is readable by the auditor's group '{owner_group}' ({}) — interaction possible",
                    utils::mode_string(mode)
                ));
                res.raise(Severity::High);
            } else {
                res.push(format!(
                    "{socket} exists but is not accessible to the auditor ({})",
                    utils::mode_string(mode)
                ));
            }
        }

        if found == 0 {
            res.push(format!(
                "no container runtime sockets found (checked {} well-known paths)",
                RUNTIME_SOCKETS.len()
            ));
        }
        res
    }

    /// docker/lxd group membership is root-equivalent (classic breakout).
    fn check_root_equivalent_groups(&self) -> AuditResult {
        let mut res = AuditResult::new("Containers", "Container-control group membership");
        let groups = utils::process_groups();

        for name in ROOT_EQUIVALENT_GROUPS {
            let Some(gid) = gid_of_group(name) else {
                continue; // group does not exist on this host
            };
            if groups.contains(&gid) {
                res.push(format!(
                    "member of '{name}' group (gid {gid}) — equivalent to root via container control"
                ));
                res.raise(Severity::High);
            }
        }

        if res.findings.is_empty() {
            res.push("not a member of docker/lxd/incus-admin".to_string());
        }
        res
    }

    /// Docker daemon listening on TCP from its explicit config.
    fn check_daemon_tcp(&self) -> AuditResult {
        let mut res = AuditResult::new("Containers", "Docker daemon TCP exposure (/etc/docker/daemon.json)");
        let path = Path::new("/etc/docker/daemon.json");
        match utils::read_small(path, 16 * 1024) {
            Ok(content) => {
                if content.contains("tcp://") {
                    res.push(format!(
                        "daemon.json exposes the daemon over TCP: hosts {:?} (value truncated)",
                        content
                            .split(|c| c == '"' || c == ',')
                            .find(|s| s.contains("tcp://"))
                            .unwrap_or("tcp://")
                    ));
                    res.raise(Severity::High);
                } else {
                    res.push("daemon.json present, no TCP listener configured".to_string());
                }
            }
            Err(_) => {
                res.push("no /etc/docker/daemon.json (default unix socket only)".to_string());
                return res;
            }
        }
        // Config tamper-ability: rewriting daemon.json redirects the daemon.
        if let Ok(meta) = utils::follow_metadata(path) {
            let groups = utils::process_groups();
            let mode = meta.permissions().mode();
            if utils::is_world_writable(&meta)
                || utils::auditor_owner_writable(mode, meta.uid(), utils::euid())
                || utils::auditor_group_writable(mode, meta.gid(), &groups, utils::euid())
            {
                res.push(format!(
                    "daemon.json is writable by the auditor ({}) — daemon config replaceable",
                    utils::mode_string(meta.permissions().mode())
                ));
                res.raise(Severity::High);
            }
        }
        res
    }

    /// In-pod Kubernetes service account: a readable projected token is a
    /// live credential for the cluster API (values never shown).
    fn check_kubernetes_serviceaccount(&self) -> AuditResult {
        let mut res = AuditResult::new("Containers", "Kubernetes service account (in-pod)");
        const SA_DIR: &str = "/var/run/secrets/kubernetes.io/serviceaccount";

        let token = Path::new(SA_DIR).join("token");
        match utils::follow_metadata(&token) {
            Ok(meta) if meta.is_file() => {
                // stat success ≠ readability: verify the auditor can really
                // open the token before calling it a live credential.
                match utils::read_small(&token, 8192) {
                    Ok(_) => {
                        res.push(format!(
                            "{} readable ({}, uid {}) — live cluster API credential (value masked)",
                            token.display(),
                            utils::mode_string(meta.permissions().mode()),
                            meta.uid()
                        ));
                        res.raise(Severity::Critical);
                    }
                    Err(_) => {
                        res.push(format!(
                            "{} exists ({}, uid {}) but is not readable by the auditor (good)",
                            token.display(),
                            utils::mode_string(meta.permissions().mode()),
                            meta.uid()
                        ));
                    }
                }
            }
            _ => {}
        }

        let namespace = Path::new(SA_DIR).join("namespace");
        if let Ok(content) = utils::read_small(&namespace, 256) {
            res.push(format!(
                "pod namespace: {}",
                content.trim()
            ));
        }

        for var in ["KUBERNETES_SERVICE_HOST", "KUBERNETES_SERVICE_PORT"] {
            if let Ok(value) = std::env::var(var) {
                res.push(format!("env '{var}' = {value} — inside a Kubernetes pod"));
                res.raise(Severity::High);
            }
        }

        if res.findings.is_empty() {
            res.push("no projected service-account token and no Kubernetes env".to_string());
        }
        res
    }

    /// Privileged-container indicator: CAP_SYS_ADMIN in the effective set
    /// of the auditor process (parse /proc/self/status, no fork).
    fn check_privileged_capabilities(&self) -> AuditResult {
        let mut res = AuditResult::new("Containers", "Privileged container indicators (CapEff)");
        let inside_container = detect_inside_container();

        let mut cap_eff: Option<u64> = None;
        let _ = utils::for_each_line(Path::new("/proc/self/status"), |line| {
            if let Some(value) = line.strip_prefix("CapEff:") {
                cap_eff = u64::from_str_radix(value.trim(), 16).ok();
            }
        });

        match cap_eff {
            Some(caps) if caps & (1u64 << 21) != 0 => {
                if inside_container || utils::euid() != 0 {
                    res.push(format!(
                        "CapEff includes CAP_SYS_ADMIN ({caps:016x}) — container escape primitives available{}",
                        if inside_container {
                            " (inside a container: privileged-class breakout)"
                        } else {
                            " (non-root process carrying CAP_SYS_ADMIN)"
                        }
                    ));
                    res.raise(Severity::High);
                } else {
                    res.push(format!(
                        "CapEff includes CAP_SYS_ADMIN ({caps:016x}) — normal for host root outside a container"
                    ));
                }
            }
            Some(_) if inside_container => {
                res.push("inside a container, no CAP_SYS_ADMIN in the effective set".to_string());
            }
            _ => {
                res.push("no CAP_SYS_ADMIN in the effective set".to_string());
            }
        }
        res
    }

    /// LXC guest configurations readable on the host — each dir is a guest
    /// whose config (often rootfs + hooks) is a tamper target.
    fn check_lxc_guests(&self) -> AuditResult {
        let mut res = AuditResult::new("Containers", "LXC/Incus guest configs (/var/lib/lxc)");
        match fs::read_dir("/var/lib/lxc") {
            Ok(entries) => {
                let mut guests: Vec<String> = entries
                    .flatten()
                    .filter(|e| e.path().is_dir())
                    .map(|e| e.file_name().to_string_lossy().to_string())
                    .collect();
                guests.sort();
                if guests.is_empty() {
                    res.push("/var/lib/lxc readable but empty".to_string());
                } else {
                    res.push(format!(
                        "{} LXC guest config dir(s) readable: {} — check config writability",
                        guests.len(),
                        guests.join(", ")
                    ));
                    res.raise(Severity::Medium);
                }
            }
            Err(_) => {
                res.skip_reason = Some(SkipReason::NotApplicable {
                    detail: "no /var/lib/lxc (LXC not installed?)".to_string(),
                });
            }
        }
        res
    }
}

/// Shared container runtime detector so `check_runtime_context` and
/// `check_privileged_capabilities` always agree. Overlayfs mounts alone
/// (for example Docker/Flatpak/live mounts on a bare host) are not treated
/// as proof of running inside a container without cgroup or marker files.
fn detect_inside_container() -> bool {
    if Path::new("/.dockerenv").exists() || Path::new("/run/.containerenv").exists() {
        return true;
    }
    let mut found_cgroup = false;
    let _ = utils::for_each_line(Path::new("/proc/1/cgroup"), |line| {
        for runtime in ["docker", "lxc", "kubepods", "containerd", "podman", "libpod"] {
            if line.contains(runtime) {
                found_cgroup = true;
            }
        }
    });
    found_cgroup
}

/// Resolve a group name to its gid via /etc/group.
fn gid_of_group(name: &str) -> Option<u32> {
    let mut gid = None;
    let _ = utils::for_each_line(Path::new("/etc/group"), |line| {
        let mut fields = line.trim().split(':');
        if fields.next() == Some(name) {
            gid = fields.nth(1).and_then(|g| g.parse().ok());
        }
    });
    gid
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_resolution_works_or_absent() {
        // root group always exists with gid 0.
        assert_eq!(gid_of_group("root"), Some(0));
        // Nonsensical groups are absent.
        assert_eq!(gid_of_group("no-such-group-xyz"), None);
    }

    #[test]
    fn runtime_socket_list_is_deduplicated() {
        let mut names: Vec<&str> = RUNTIME_SOCKETS.to_vec();
        names.sort_unstable();
        let len = names.len();
        names.dedup();
        assert_eq!(names.len(), len);
    }
}
