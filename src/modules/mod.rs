//! Registry of all active audit modules.
//!
//! linpeas.sh parity map (all checks zero-fork unless noted):
//! - files.rs      — SUID/SGID (whitelist + GTFOBins), file capabilities,
//!                   world-writable executables/dirs, fstab options, /etc
//!                   write access, ld.so.preload, writable systemd units &
//!                   udev rules, backup artifacts, credential-shaped file
//!                   names, recent /etc modifications, active mounts
//! - users.rs      — UID-0, shadow, sudoers (NOPASSWD/env_keep LD_*/wild-
//!                   cards), passwordless `sudo -l` (allowed fork), privilege
//!                   groups, doas + doas.d, PAM anomalies, nsswitch, SSH
//!                   keys, authorized_keys
//! - processes.rs  — crontab / cron.d / periodic dirs / spool / at spool /
//!                   systemd timers, cron command wildcard+relative-path
//!                   risk, /proc scan (EDR/AV, uid-0 cwd, cmdline creds),
//!                   root process binaries (writable / deleted)
//! - system.rs     — os-release / kernel + uptime / kernel & sudo CVE hints
//!                   / ASLR / kptr / PATH / env secrets
//! - network.rs    — wildcard vs loopback TCP listeners, wildcard UDP,
//!                   /etc/hosts, /etc/resolv.conf, sshd_config, /etc/exports,
//!                   VPN configs, SNMP, samba, ifaces
//! - software.rs   — dpkg/apk/pacman package counts, package CVE hints,
//!                   privesc tools on PATH, snap/flatpak, user package dirs
//! - secrets.rs    — home credential files, shell histories, /etc configs,
//!                   web app configs, docker registry auth, wifi PSKs
//!                   (values never shown)
//! - containers.rs — runtime context, runtime sockets, docker/lxd groups,
//!                   daemon.json TCP + writability, k8s service account,
//!                   CapEff privileged indicators, LXC guests
//! - cloud.rs      — AWS/GCP/Azure/K8s credential files, env vars,
//!                   cloud-init state + rendered user-data scan, cluster
//!                   admin kubeconfigs
//! - defenses.rs   — SELinux/AppArmor, hardening sysctls, boot flags,
//!                   CPU vulnerability matrix, polkit dirs, firewall,
//!                   auditd
//! - core/cve.rs   — version-range CVE hint tables (sudo, polkit, kernel,
//!                   glibc, openssh, screen, vim) + dpkg version database
//!
//! Out of scope by design: metadata-endpoint probes and Windows checks
//! (zero-network contract, Linux-only target).
//!
//! Add every new module to [`registry`] below — the runner picks it up
//! automatically (parallel execution + deterministic output ordering).

use std::sync::Arc;

use crate::core::types::AuditModule;

pub mod cloud;
pub mod containers;
pub mod defenses;
pub mod files;
pub mod network;
pub mod processes;
pub mod secrets;
pub mod software;
pub mod system;
pub mod users;

/// All active modules. Order is irrelevant for correctness: the runner
/// executes everything in parallel and sorts the results deterministically
/// afterwards.
pub fn registry() -> Vec<Arc<dyn AuditModule>> {
    vec![
        Arc::new(files::SuidSgidScanner),
        Arc::new(users::UsersModule),
        Arc::new(processes::ProcessesModule),
        Arc::new(system::SystemModule),
        Arc::new(network::NetworkModule),
        Arc::new(software::SoftwareModule),
        Arc::new(secrets::SecretsModule),
        Arc::new(containers::ContainersModule),
        Arc::new(cloud::CloudModule),
        Arc::new(defenses::DefensesModule),
    ]
}
