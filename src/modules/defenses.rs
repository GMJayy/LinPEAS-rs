//! defenses.rs — defensive posture auditing: mandatory access control,
//! kernel hardening sysctls, firewall configuration, auditd and grsecurity.
//!
//! Everything is read from /proc/sys, /sys and /etc configuration files —
//! no `aa-status`/`getenforce`/`iptables` forks.

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

use crate::core::types::{AuditModule, AuditResult, Severity};
use crate::core::utils;

pub struct DefensesModule;

/// (path, max-bytes) sysctls checked for hardening. Values outside the
/// hardened range become findings.
const HARDENING_SYSCTLS: &[(&str, &str, u64)] = &[
    // (path, label, guard limit in bytes)
    ("/proc/sys/kernel/yama/ptrace_scope", "kernel.yama.ptrace_scope", 64),
    ("/proc/sys/kernel/unprivileged_bpf_disabled", "kernel.unprivileged_bpf_disabled", 64),
    ("/proc/sys/kernel/dmesg_restrict", "kernel.dmesg_restrict", 64),
    ("/proc/sys/kernel/perf_event_paranoid", "kernel.perf_event_paranoid", 64),
    ("/proc/sys/kernel/unprivileged_userfaultfd", "kernel.unprivileged_userfaultfd", 64),
    ("/proc/sys/fs/protected_symlinks", "fs.protected_symlinks", 64),
    ("/proc/sys/fs/protected_hardlinks", "fs.protected_hardlinks", 64),
    ("/proc/sys/fs/protected_fifos", "fs.protected_fifos", 64),
    ("/proc/sys/fs/protected_regular", "fs.protected_regular", 64),
    ("/proc/sys/kernel/unprivileged_userns_clone", "kernel.unprivileged_userns_clone", 64),
    ("/proc/sys/kernel/kexec_load_disabled", "kernel.kexec_load_disabled", 64),
    ("/proc/sys/net/ipv4/conf/all/rp_filter", "net.ipv4.conf.all.rp_filter", 64),
    ("/proc/sys/net/ipv4/conf/all/accept_redirects", "net.ipv4.conf.all.accept_redirects", 64),
    ("/proc/sys/kernel/sysrq", "kernel.sysrq", 64),
];

impl AuditModule for DefensesModule {
    fn id(&self) -> &'static str {
        "defenses"
    }

    fn audit(&self) -> Vec<AuditResult> {
        vec![
            self.check_mac(),
            self.check_hardening(),
            self.check_cmdline_mitigations(),
            self.check_cpu_vulnerabilities(),
            self.check_polkit_dirs(),
            self.check_firewall(),
            self.check_auditd(),
            self.check_grsecurity(),
        ]
    }
}

impl DefensesModule {
    /// SELinux / AppArmor presence and mode.
    fn check_mac(&self) -> AuditResult {
        let mut res = AuditResult::new("Defenses", "Mandatory access control (SELinux / AppArmor)");

        if Path::new("/sys/fs/selinux").exists() {
            match utils::read_small(Path::new("/sys/fs/selinux/enforce"), 64) {
                Ok(state) if state.trim() == "1" => {
                    res.push("SELinux: enforcing".to_string());
                }
                Ok(_) => {
                    res.push("SELinux: permissive — policy violations logged, not blocked".to_string());
                    res.raise(Severity::Medium);
                }
                Err(_) => {
                    res.push("SELinux filesystem present, enforce flag unreadable".to_string());
                }
            }
        } else if Path::new("/sys/kernel/security/apparmor").exists() {
            match utils::read_small(Path::new("/proc/self/attr/current"), 256) {
                Ok(profile) => {
                    let profile = profile.trim();
                    if profile == "unconfined" {
                        res.push("AppArmor: installed, auditor unconfined".to_string());
                    } else {
                        res.push(format!("AppArmor: auditor confined to '{profile}'"));
                    }
                    if let Ok(profiles_raw) =
                        utils::read_small(Path::new("/sys/kernel/security/apparmor/profiles"), 262_144)
                    {
                        let (enforce, complain) = summarize_apparmor_profiles(&profiles_raw);
                        if enforce == 0 && complain == 0 {
                            res.push("AppArmor: 0 profiles loaded".to_string());
                            res.raise(Severity::Low);
                        } else if enforce == 0 {
                            res.push(format!(
                                "AppArmor: 0 profiles in enforce mode ({complain} in complain mode)"
                            ));
                            res.raise(Severity::Low);
                        } else {
                            res.push(format!(
                                "AppArmor profiles loaded: {enforce} enforce, {complain} complain"
                            ));
                        }
                    }
                }
                Err(_) => {
                    res.push("AppArmor: installed".to_string());
                }
            }
        } else if Path::new("/sys/module/apparmor").exists() {
            let enabled = utils::read_small(Path::new("/sys/module/apparmor/parameters/enabled"), 16)
                .map(|s| s.trim().eq_ignore_ascii_case("Y"))
                .unwrap_or(false);
            if enabled {
                res.push("AppArmor: kernel module enabled (securityfs not mounted or unreadable)".to_string());
            } else {
                res.push("AppArmor: kernel module present, status unverified (securityfs unavailable)".to_string());
            }
        } else {
            res.push("no SELinux and no AppArmor - process-level MAC absent".to_string());
            res.raise(Severity::Low);
        }
        res
    }

    /// Kernel hardening sysctls — every deviation is one finding line.
    fn check_hardening(&self) -> AuditResult {
        let mut res = AuditResult::new("Defenses", "Kernel hardening sysctls");
        let mut checked = 0usize;

        for (path, label, max) in HARDENING_SYSCTLS {
            let Ok(value) = utils::read_small(Path::new(path), *max) else {
                continue; // sysctl not exposed on this kernel
            };
            let value = value.trim().to_string();
            let Ok(numeric) = value.parse::<i64>() else {
                continue;
            };
            checked += 1;
            match label.as_ref() {
                "kernel.yama.ptrace_scope" if numeric == 0 => {
                    res.push(format!("{label}={value} — any process can ptrace any other"));
                    res.raise(Severity::Medium);
                }
                "kernel.unprivileged_bpf_disabled" if numeric == 0 => {
                    res.push(format!("{label}={value} — unprivileged users can load BPF programs"));
                    res.raise(Severity::Medium);
                }
                "kernel.dmesg_restrict" if numeric == 0 => {
                    res.push(format!("{label}={value} — kernel log readable by everyone"));
                    res.raise(Severity::Low);
                }
                "kernel.perf_event_paranoid" if numeric <= 1 => {
                    res.push(format!("{label}={value} — permissive perf_event access"));
                    res.raise(Severity::Low);
                }
                "kernel.unprivileged_userfaultfd" if numeric == 1 => {
                    res.push(format!("{label}={value} — unprivileged userfaultfd enabled"));
                    res.raise(Severity::Low);
                }
                "fs.protected_symlinks" if numeric == 0 => {
                    res.push(format!("{label}={value} — sticky-dir symlink attacks possible"));
                    res.raise(Severity::Low);
                }
                "fs.protected_hardlinks" if numeric == 0 => {
                    res.push(format!("{label}={value} — sticky-dir hardlink attacks possible"));
                    res.raise(Severity::Low);
                }
                "fs.protected_fifos" if numeric == 0 => {
                    res.push(format!("{label}={value} — FIFO abuse in sticky dirs possible"));
                    res.raise(Severity::Low);
                }
                "fs.protected_regular" if numeric == 0 => {
                    res.push(format!("{label}={value} — regular-file creation in sticky dirs unprotected"));
                    res.raise(Severity::Low);
                }
                "kernel.unprivileged_userns_clone" if numeric == 1 => {
                    res.push(format!("{label}={value} — unprivileged user namespaces enabled"));
                    res.raise(Severity::Low);
                }
                "kernel.kexec_load_disabled" if numeric == 0 => {
                    res.push(format!("{label}={value} — kexec kernel loading not locked"));
                    res.raise(Severity::Low);
                }
                "net.ipv4.conf.all.rp_filter" if numeric == 0 => {
                    res.push(format!("{label}={value} — reverse-path filtering disabled"));
                    res.raise(Severity::Low);
                }
                "net.ipv4.conf.all.accept_redirects" if numeric == 1 => {
                    res.push(format!("{label}={value} — ICMP redirects accepted"));
                    res.raise(Severity::Low);
                }
                // 176 = sync(16) + remount-ro(32) + boot(128): the Ubuntu
                // default since 2010 — SAK/debug/reboot-by-sysrq disabled.
                // Flagging it as a deviation is noise on Ubuntu hosts.
                "kernel.sysrq" if numeric == 176 => {
                    res.push(format!(
                        "{label}={value} — SysRq limited to sync/remount-ro/reboot (distro default)"
                    ));
                }
                "kernel.sysrq" if numeric != 0 => {
                    res.push(format!("{label}={value} — SysRq magic keys fully enabled"));
                    res.raise(Severity::Low);
                }
                _ => {} // hardened value or unknown label
            }
        }

        if checked == 0 {
            res.skip_reason = Some(crate::core::types::SkipReason::NotApplicable {
                detail: "none of the audited sysctls are exposed on this kernel".to_string(),
            });
        } else if res.findings.is_empty() {
            res.push(format!(
                "{checked} sysctls checked, all at hardened defaults"
            ));
        }
        res
    }

    /// Firewall configuration presence — file-based, no rule dumping.
    fn check_firewall(&self) -> AuditResult {
        let mut res = AuditResult::new("Defenses", "Host firewall configuration");
        let mut detected: Vec<String> = Vec::new();

        // Which filtering layer is active decides whether a disabled ufw is
        // an actual gap or just a redundant stack. Detect nftables/iptables/
        // firewalld FIRST so the ufw note can reference them.
        if Path::new("/etc/firewalld/firewalld.conf").exists()
            || Path::new("/etc/firewalld/zones").exists()
        {
            detected.push("firewalld".to_string());
        }
        let nft_rules = Path::new("/etc/nftables.conf")
            .is_file()
            .then(|| utils::read_small(Path::new("/etc/nftables.conf"), 256 * 1024).ok())
            .flatten()
            .filter(|content| {
                content
                    .lines()
                    .any(|l| {
                        let l = l.trim();
                        (l.starts_with("table ") || l.starts_with("chain ") || l.contains("add rule"))
                            && !l.starts_with('#')
                    })
            });
        if nft_rules.is_some() {
            detected.push("nftables (rules present)".to_string());
        }
        for rules in [
            "/etc/iptables/rules.v4",
            "/etc/iptables/rules.v6",
            "/etc/iptables/iptables.rules",
            "/etc/iptables/ip6tables.rules",
        ] {
            if Path::new(rules).exists() {
                detected.push("iptables (saved ruleset)".to_string());
                break;
            }
        }

        match utils::read_small(Path::new("/etc/ufw/ufw.conf"), 4 * 1024) {
            Ok(content) => {
                if content.lines().any(|l| l.trim() == "ENABLED=yes") {
                    detected.push("ufw (enabled)".to_string());
                } else if detected.is_empty() {
                    res.push("ufw installed but disabled — and no other firewall layer detected".to_string());
                    res.raise(Severity::Low);
                } else {
                    // A disabled ufw next to a working nftables/iptables layer
                    // is a fact, not a vulnerability.
                    res.push(format!(
                        "ufw installed but disabled (host filtering handled by {})",
                        detected.join(", ")
                    ));
                }
            }
            Err(_) => {}
        }

        if detected.is_empty() {
            if res.findings.is_empty() {
                res.push("no firewall configuration detected — host accepts all inbound".to_string());
                res.raise(Severity::Low);
            }
        } else {
            res.push(format!("configured: {}", detected.join(", ")));
        }
        res
    }

    /// auditd presence — information only (an auditor's own blind spot).
    fn check_auditd(&self) -> AuditResult {
        let mut res = AuditResult::new("Defenses", "System auditing (auditd)");
        if Path::new("/etc/audit/auditd.conf").exists() {
            res.push("auditd installed".to_string());
        } else {
            res.push("no auditd configuration found".to_string());
        }
        res
    }

    /// Kernel command line: hardening explicitly disabled at boot
    /// (`mitigations=off`, `nokaslr`, `nopti`, `module.sig_enforce=0`).
    fn check_cmdline_mitigations(&self) -> AuditResult {
        let mut res = AuditResult::new("Defenses", "Kernel boot flags (/proc/cmdline)");
        match utils::read_small(Path::new("/proc/cmdline"), 4 * 1024) {
            Ok(content) => {
                let flags: Vec<&str> = content.split_whitespace().collect();
                res.push(format!("cmdline: {content}"));
                const DANGEROUS_FLAGS: &[(&str, &str)] = &[
                    ("mitigations=off", "all CPU mitigations disabled"),
                    ("nokaslr", "KASLR disabled at boot"),
                    ("nopti", "kernel page-table isolation disabled"),
                    ("nosmap", "SMAP disabled"),
                    ("nosmep", "SMEP disabled"),
                    ("module.sig_enforce=0", "module signature enforcement off"),
                    ("arm64.nopauth", "pointer authentication disabled"),
                ];
                let mut flagged = 0usize;
                for (needle, why) in DANGEROUS_FLAGS {
                    if flags.iter().any(|f| f.contains(needle)) {
                        res.push(format!("'{needle}' — {why}"));
                        res.raise(Severity::Medium);
                        flagged += 1;
                    }
                }
                if flagged == 0 {
                    res.push("no hardening-defeating boot flags".to_string());
                }
            }
            Err(err) => {
                res.skip_reason = Some(err.skip_reason());
            }
        }
        res
    }

    /// CPU vulnerability exposure from /sys — each entry the kernel lists
    /// as "Vulnerable" is a reboot-level mitigation gap.
    fn check_cpu_vulnerabilities(&self) -> AuditResult {
        let mut res = AuditResult::new("Defenses", "CPU vulnerabilities (/sys/devices/system/cpu/vulnerabilities)");
        let dir = Path::new("/sys/devices/system/cpu/vulnerabilities");
        let Ok(entries) = std::fs::read_dir(dir) else {
            res.push("vulnerability list not exposed on this kernel".to_string());
            return res;
        };

        let mut vulnerable = 0usize;
        let mut mitigation = 0usize;
        let mut flagged_names: Vec<String> = Vec::new();
        for entry in entries.flatten() {
            let Ok(state) = utils::read_small(&entry.path(), 256) else {
                continue;
            };
            let state = state.trim();
            let name = entry.file_name().to_string_lossy().to_string();
            if state.starts_with("Vulnerable") {
                vulnerable += 1;
                flagged_names.push(name);
            } else if state.starts_with("Mitigation") {
                mitigation += 1;
            }
        }
        if vulnerable > 0 {
            flagged_names.sort();
            res.push(format!(
                "{vulnerable} CPU issue(s) listed as Vulnerable: {} — mitigations absent",
                flagged_names.join(", ")
            ));
            res.raise(Severity::Medium);
        }
        if mitigation > 0 {
            res.push(format!("{mitigation} CPU issue(s) mitigated"));
        }
        if vulnerable == 0 && mitigation == 0 {
            res.push("no vulnerability state entries readable".to_string());
        }
        res
    }

    /// polkit rule directories writable by the auditor — rules decide which
    /// actions users may take as root, so write access is escalation.
    fn check_polkit_dirs(&self) -> AuditResult {
        let mut res = AuditResult::new("Defenses", "polkit rule directories");
        let euid = utils::euid();
        let groups = utils::process_groups();
        let mut checked = 0usize;
        for dir in [
            "/etc/polkit-1/rules.d",
            "/usr/share/polkit-1/rules.d",
            "/etc/polkit-1/localauthority",
            "/etc/polkit-1/localauthority.conf.d",
        ] {
            let Ok(meta) = utils::follow_metadata(Path::new(dir)) else {
                continue;
            };
            checked += 1;
            let mode = meta.permissions().mode();
            let owner = utils::auditor_owner_writable(mode, meta.uid(), euid);
            let group = utils::auditor_group_writable(mode, meta.gid(), &groups, euid);
            if utils::is_world_writable(&meta) || owner || group {
                res.push(format!(
                    "{dir} is writable by the auditor ({}) — polkit policy replaceable",
                    utils::mode_string(mode)
                ));
                res.raise(Severity::High);
            }
        }
        if checked == 0 {
            res.push("no polkit rule directories found".to_string());
        } else if res.findings.is_empty() {
            res.push(format!(
                "{checked} polkit directories checked — none writable by the auditor"
            ));
        }
        res
    }

    fn check_grsecurity(&self) -> AuditResult {
        let mut res = AuditResult::new("Defenses", "grsecurity / PaX");
        if Path::new("/proc/sys/kernel/grsecurity").exists() {
            res.push("grsecurity/PaX detected".to_string());
        } else {
            res.push("no grsecurity/PaX (stock kernel)".to_string());
        }
        res
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hardening_table_paths_exist_or_are_absent_gracefully() {
        // Every sysctl path is absolute and under /proc/sys.
        for (path, label, max) in HARDENING_SYSCTLS {
            assert!(path.starts_with("/proc/sys/"), "{path}");
            assert!(!label.is_empty());
            assert!(*max >= 32);
        }
    }
}

/// Count `(enforce, complain)` profiles from `/sys/kernel/security/apparmor/profiles`.
pub fn summarize_apparmor_profiles(content: &str) -> (usize, usize) {
    let mut enforce = 0usize;
    let mut complain = 0usize;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.ends_with("(enforce)") {
            enforce += 1;
        } else if trimmed.ends_with("(complain)") {
            complain += 1;
        }
    }
    (enforce, complain)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_apparmor_profile_modes() {
        let sample = "/usr/sbin/sshd (enforce)\n/usr/bin/man (complain)\n/usr/sbin/cupsd (enforce)\n";
        assert_eq!(summarize_apparmor_profiles(sample), (2, 1));
        assert_eq!(summarize_apparmor_profiles(""), (0, 0));
    }
}
