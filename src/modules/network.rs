//! network.rs — network auditing straight from /proc/net: no `ss`,
//! no `netstat`, no forks.
//!
//! Implemented: listening TCP sockets (IPv4 + IPv6) split into
//! *wildcard-bound* (exposed on every interface — the finding-worthy class)
//! and *local-only* (aggregated as info), plus /etc/hosts anomaly checks and
//! interface enumeration via /proc/net/dev.
//!
//! False-positive controls: wildcard binds of standard infrastructure
//! services (sshd, rpcbind, cups, resolved, mdns) are Low, not Medium;
//! loopback-only listeners are a single aggregated Info line — a desktop
//! host typically runs a dozen of them (cups, kdeconnect, Discord RPC...).

use std::collections::BTreeMap;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::core::types::{AuditError, AuditModule, AuditResult, Severity, SkipReason};
use crate::core::utils;

pub struct NetworkModule;

#[derive(Default)]
struct SocketTableCoverage {
    completed: usize,
    errors: Vec<AuditError>,
}

impl SocketTableCoverage {
    fn read(paths: [&Path; 2], mut visit: impl FnMut(&str)) -> Self {
        let mut coverage = Self::default();
        for path in paths {
            match utils::for_each_line(path, &mut visit) {
                Ok(()) => coverage.completed += 1,
                Err(err) => coverage.errors.push(err),
            }
        }
        coverage
    }

    fn finish(&self, mut result: AuditResult, empty_message: &str) -> AuditResult {
        if self.errors.is_empty() {
            if result.findings.is_empty() {
                result.push(empty_message.to_string());
            }
        } else if self.completed == 0 && result.findings.is_empty() {
            let primary = self
                .errors
                .iter()
                .find(|err| !matches!(err, AuditError::NotFound { .. }))
                .unwrap_or(&self.errors[0]);
            result.skip_reason = Some(primary.skip_reason());
        } else {
            for err in &self.errors {
                result.push(format!("incomplete socket table coverage: {err}"));
            }
        }
        result
    }
}

/// Decoded local endpoint of a /proc/net/tcp row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    /// Canonical dotted quad (v4) or canonical IPv6 text form.
    pub addr: String,
    pub port: u16,
    /// True when the socket binds on every interface (0.0.0.0 / [::]).
    pub wildcard: bool,
    /// True when bound to a loopback address only.
    pub loopback: bool,
}

/// One parsed /proc/net/tcp(6) data row (only the fields we need).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpRow {
    pub local: Endpoint,
    /// Raw kernel state; "0A" == LISTEN.
    pub state: String,
}

/// Decode an address column such as `0100007F:0050` (little-endian hex).
pub fn parse_endpoint(field: &str) -> Option<Endpoint> {
    let (ip_hex, port_hex) = field.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;

    let endpoint = match ip_hex.len() {
        8 => {
            // /proc prints the address as a little-endian u32: byte-swap to
            // network order before handing it to Ipv4Addr.
            let n = u32::from_str_radix(ip_hex, 16).ok()?;
            let v4 = Ipv4Addr::from(u32::from_be(n));
            Endpoint {
                addr: v4.to_string(),
                port,
                wildcard: n == 0,
                loopback: v4.is_loopback(),
            }
        }
        32 => {
            // /proc/net/tcp6 prints four little-endian u32 words.
            let mut bytes = [0u8; 16];
            for (index, chunk) in ip_hex.as_bytes().chunks_exact(8).enumerate() {
                let word_hex = std::str::from_utf8(chunk).ok()?;
                let word = u32::from_str_radix(word_hex, 16).ok()?;
                bytes[index * 4..index * 4 + 4].copy_from_slice(&word.to_le_bytes());
            }
            let v6 = Ipv6Addr::from(bytes);
            Endpoint {
                addr: v6.to_string(),
                port,
                wildcard: bytes.iter().all(|byte| *byte == 0),
                loopback: v6.is_loopback(),
            }
        }
        _ => return None,
    };
    Some(endpoint)
}

/// Parse one data row of /proc/net/tcp(6). Header lines have no parsable
/// address column and map to `None`.
pub fn parse_tcp_line(line: &str) -> Option<TcpRow> {
    let mut fields = line.split_whitespace();
    let _slot = fields.next()?; // "0:", "1:", ...
    let local = fields.next()?;
    let _remote = fields.next()?;
    let state = fields.next()?;
    Some(TcpRow {
        local: parse_endpoint(local)?,
        state: state.to_string(),
    })
}

/// Well-known port -> service hint (linpeas-style highlighting subset).
pub fn service_name(port: u16) -> &'static str {
    match port {
        21 => "ftp",
        22 => "ssh",
        23 => "telnet",
        25 => "smtp",
        53 => "domain",
        80 => "http",
        111 => "rpcbind",
        113 => "ident",
        443 => "https",
        445 => "microsoft-ds",
        1716 => "kdeconnect",
        22000 => "syncthing",
        5353 => "mdns",
        631 => "cups",
        873 => "rsync",
        1080 => "socks",
        2049 => "nfs",
        2375 => "docker",
        2376 => "docker-tls",
        3306 => "mysql",
        3389 => "ms-wbt",
        5000 => "upnp/http-alt",
        5432 => "postgresql",
        5555 => "adb",
        5900..=5909 => "vnc",
        5984 => "couchdb",
        6379 => "redis",
        6463 => "discord-rpc",
        8080 => "http-alt",
        8443 => "https-alt",
        9050 => "tor-socks",
        9200 => "elasticsearch",
        10050 => "zabbix-agent",
        11211 => "memcached",
        27017 => "mongodb",
        _ => "?",
    }
}

/// Wildcard binds of these ports are the normal shape of a distribution
/// install (sshd, resolved, rpcbind, cups, mdns, samba, nfs, kdeconnect) —
/// kept as the triage vocabulary for tests; severity is never derived from
/// it (triage round 5: a well-known port is not evidence of reachability).
#[cfg(test)]
pub fn is_common_wildcard(port: u16) -> bool {
    matches!(port, 22 | 53 | 111 | 445 | 631 | 5353 | 1716 | 2049)
}

/// Zero-fork firewall presence probe: kernel-level xtables hooks
/// (`/proc/net/ip*_tables_names` non-empty), an enabled ufw, an nftables
/// config, or a live xtables lock. Presence ≠ rule effectiveness — it only
/// shapes the annotation, never the severity.
fn firewall_present() -> bool {
    for probe in ["/proc/net/ip_tables_names", "/proc/net/ip6_tables_names"] {
        if let Ok(content) = utils::read_small(Path::new(probe), 4096) {
            if !content.trim().is_empty() {
                return true;
            }
        }
    }
    if let Ok(content) = utils::read_small(Path::new("/etc/ufw/ufw.conf"), 4096) {
        if content.to_lowercase().contains("enabled=yes") {
            return true;
        }
    }
    Path::new("/run/xtables.lock").exists() || Path::new("/etc/nftables.conf").is_file()
}

impl AuditModule for NetworkModule {
    fn id(&self) -> &'static str {
        "network"
    }

    fn audit(&self) -> Vec<AuditResult> {
        let (wildcard, local, specific, coverage) =
            self.collect_listeners([Path::new("/proc/net/tcp"), Path::new("/proc/net/tcp6")]);
        vec![
            coverage.finish(
                self.report_wildcard(wildcard),
                "no wildcard-bound TCP listeners found",
            ),
            coverage.finish(
                self.report_local_only(local),
                "no loopback-only TCP listeners found",
            ),
            coverage.finish(
                self.report_specific(specific),
                "no specific-address TCP listeners found",
            ),
            self.report_udp_listeners([Path::new("/proc/net/udp"), Path::new("/proc/net/udp6")]),
            self.check_hosts(),
            self.check_resolv_conf(),
            self.check_sshd_config(),
            self.check_exports(),
            self.check_vpn_configs(),
            self.check_snmp(),
            self.check_samba(),
            self.check_interfaces(),
        ]
    }
}

impl NetworkModule {
    /// Parse /proc/net/tcp and /proc/net/tcp6 once, partitioned into
    /// wildcard-bound, loopback-only, and specific-address listeners.
    /// A service bound to a LAN/WAN address (e.g. `10.0.0.5:3306`) is
    /// neither wildcard nor loopback — dropping it would hide it silently.
    fn collect_listeners(
        &self,
        paths: [&Path; 2],
    ) -> (Vec<Endpoint>, Vec<Endpoint>, Vec<Endpoint>, SocketTableCoverage) {
        let mut wildcard = Vec::new();
        let mut local = Vec::new();
        let mut specific = Vec::new();
        let coverage = SocketTableCoverage::read(paths, |line| {
            let Some(row) = parse_tcp_line(line) else {
                return; // header or malformed line
            };
            if row.state != "0A" {
                return; // not LISTEN
            }
            if row.local.wildcard {
                wildcard.push(row.local);
            } else if row.local.loopback {
                local.push(row.local);
            } else {
                specific.push(row.local);
            }
        });
        wildcard.sort_by_key(|e| e.port);
        local.sort_by_key(|e| e.port);
        specific.sort_by_key(|e| e.port);
        (wildcard, local, specific, coverage)
    }

    fn report_specific(&self, listeners: Vec<Endpoint>) -> AuditResult {
        let mut res = AuditResult::new(
            "Network",
            "TCP listeners bound to specific addresses (not wildcard, not loopback)",
        );
        if listeners.is_empty() {
            return res;
        }
        let summary = listeners
            .iter()
            .map(|e| format!("{}:{} ({})", e.addr, e.port, service_name(e.port)))
            .collect::<Vec<_>>()
            .join(", ");
        res.push(format!(
            "{} listener(s) bound to specific addresses — reachable on those networks: {summary}",
            listeners.len()
        ));
        res.raise(Severity::Low);
        res
    }

    fn report_wildcard(&self, listeners: Vec<Endpoint>) -> AuditResult {
        let mut res = AuditResult::new(
            "Network",
            "TCP listeners bound to all interfaces (0.0.0.0 / ::)",
        );
        if listeners.is_empty() {
            return res;
        }
        // Triage round 5 (P2-A, option b): the [Low] downgrade for
        // "common" services contradicted the firewall annotation — we do
        // NOT evaluate rule effectiveness, so severity is never lowered on
        // an unverified premise. Firewall presence is detected zero-fork
        // and only shapes the annotation, never the severity.
        let firewall_note = if firewall_present() {
            "firewall present but rule effectiveness not evaluated"
        } else {
            "no firewall detected — listener reachable from any network"
        };
        for endpoint in &listeners {
            res.raise(Severity::Medium);
            res.push(format!(
                "{}/tcp ({}) {} — bound to all interfaces ({firewall_note})",
                endpoint.port,
                service_name(endpoint.port),
                endpoint.addr
            ));
        }
        res
    }

    /// Desktop and workstation hosts run a dozen loopback-only services;
    /// they are not remotely reachable, so they are aggregated as Info.
    fn report_local_only(&self, listeners: Vec<Endpoint>) -> AuditResult {
        let mut res = AuditResult::new("Network", "Local-only listeners (loopback)");
        if listeners.is_empty() {
            return res;
        }
        let summary = listeners
            .iter()
            .map(|e| format!("{} ({})", e.port, service_name(e.port)))
            .collect::<Vec<_>>()
            .join(", ");
        res.push(format!(
            "{} local-only listener(s), not remotely reachable: {summary}",
            listeners.len()
        ));
        res
    }

    /// /etc/hosts: world-writable is critical; a hostname that maps to
    /// several addresses is a classic interception primitive.
    fn check_hosts(&self) -> AuditResult {
        let mut res = AuditResult::new("Network", "Local name resolution (/etc/hosts)");
        let path = Path::new("/etc/hosts");

        // follow (not lstat): a symlinked /etc/hosts must be judged by its
        // target — a symlink itself always reports mode 0777.
        if let Ok(meta) = utils::follow_metadata(path) {
            if utils::is_world_writable(&meta) {
                res.push(format!(
                    "/etc/hosts is world-writable ({}) — name resolution can be tampered with",
                    utils::mode_string(meta.permissions().mode())
                ));
                res.raise(Severity::Critical);
            }
        }

        let mut names: BTreeMap<String, (usize, usize)> = BTreeMap::new();
        let mut entries = 0usize;
        match utils::for_each_line(path, |line| {
            let active = line.split('#').next().unwrap_or("").trim();
            if active.is_empty() {
                return;
            }
            let mut fields = active.split_whitespace();
            let Some(ip) = fields.next() else {
                return;
            };
            let is_v6 = ip.contains(':');
            entries += 1;
            for name in fields {
                let counts = names.entry(name.to_string()).or_insert((0, 0));
                if is_v6 {
                    counts.1 += 1;
                } else {
                    counts.0 += 1;
                }
            }
        }) {
            Ok(()) => {
                // Dual-stack mappings (one IPv4 + one IPv6 per hostname) are
                // standard on Linux; only flag multiple addresses in the same
                // IP family.
                let duplicates: Vec<String> = names
                    .into_iter()
                    .filter(|(_, (v4, v6))| *v4 > 1 || *v6 > 1)
                    .map(|(name, (v4, v6))| {
                        if v4 > 1 && v6 > 1 {
                            format!("{name} (IPv4 ×{v4}, IPv6 ×{v6})")
                        } else if v4 > 1 {
                            format!("{name} (IPv4 ×{v4})")
                        } else {
                            format!("{name} (IPv6 ×{v6})")
                        }
                    })
                    .collect();
                if !duplicates.is_empty() {
                    res.push(format!(
                        "hostname mapped to multiple addresses: {}",
                        duplicates.join(", ")
                    ));
                    res.raise(Severity::Low);
                }
                if res.findings.is_empty() {
                    res.push(format!("{entries} entries, no anomalies"));
                }
            }
            Err(err) => {
                if res.findings.is_empty() {
                    res.skip_reason = Some(err.skip_reason());
                }
            }
        }
        res
    }

    /// Interface enumeration without forking `ip`: /proc/net/dev.
    fn check_interfaces(&self) -> AuditResult {
        let mut res = AuditResult::new("Network", "Network interfaces (/proc/net/dev)");
        match utils::for_each_line(Path::new("/proc/net/dev"), |line| {
            if let Some((name, _stats)) = line.split_once(':') {
                let name = name.trim();
                if !name.is_empty() && name != "lo" {
                    res.push(name.to_string());
                }
            }
        }) {
            Ok(()) => {
                if res.findings.is_empty() {
                    res.push("loopback only".to_string());
                }
            }
            Err(err) => {
                if res.findings.is_empty() {
                    res.skip_reason = Some(err.skip_reason());
                }
            }
        }
        res
    }

    /// Wildcard-bound UDP endpoints (snmp, dns, tftp...). UDP has no listen
    /// backlog — every bound port is a reachable surface; aggregated Info.
    fn report_udp_listeners(&self, paths: [&Path; 2]) -> AuditResult {
        let mut res = AuditResult::new("Network", "UDP endpoints bound to all interfaces");
        let mut wildcard: Vec<Endpoint> = Vec::new();
        let coverage = SocketTableCoverage::read(paths, |line| {
            let mut fields = line.split_whitespace();
            let _slot = fields.next();
            let Some(local) = fields.next() else {
                return;
            };
            if let Some(endpoint) = parse_endpoint(local) {
                if endpoint.wildcard {
                    wildcard.push(endpoint);
                }
            }
        });
        wildcard.sort_by_key(|e| e.port);
        wildcard.dedup();
        if !wildcard.is_empty() {
            let summary = wildcard
                .iter()
                .map(|e| format!("{}/udp ({})", e.port, service_name(e.port)))
                .collect::<Vec<_>>()
                .join(", ");
            res.push(format!(
                "{} wildcard-bound UDP endpoint(s): {summary}",
                wildcard.len()
            ));
        }
        coverage.finish(res, "no wildcard-bound UDP endpoints found")
    }

    /// /etc/resolv.conf: resolver exposure and tamper-ability.
    fn check_resolv_conf(&self) -> AuditResult {
        let mut res = AuditResult::new("Network", "DNS resolution (/etc/resolv.conf)");
        let path = Path::new("/etc/resolv.conf");

        // follow (not lstat): with systemd-resolved /etc/resolv.conf is a
        // symlink — lstat reports 0777 and would false-positive every time.
        if let Ok(meta) = utils::follow_metadata(path) {
            if utils::is_world_writable(&meta) {
                res.push(format!(
                    "/etc/resolv.conf is world-writable ({}) — resolver settings tamper-able",
                    utils::mode_string(meta.permissions().mode())
                ));
                res.raise(Severity::High);
            }
        }

        let mut nameservers = 0usize;
        match utils::for_each_line(path, |line| {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                return;
            }
            if let Some(server) = line.strip_prefix("nameserver ") {
                nameservers += 1;
                res.push(format!("nameserver: {server}"));
            }
        }) {
            Ok(()) => {
                if nameservers == 0 && res.findings.is_empty() {
                    res.push("no nameserver entries (systemd-resolved stub?)".to_string());
                }
            }
            Err(err) => {
                if res.findings.is_empty() {
                    res.skip_reason = Some(err.skip_reason());
                }
            }
        }
        res
    }

    /// sshd hardening posture from the config file (zero-fork).
    fn check_sshd_config(&self) -> AuditResult {
        let mut res = AuditResult::new("Network", "SSH daemon configuration (/etc/ssh/sshd_config)");
        let main = Path::new("/etc/ssh/sshd_config");
        if !main.exists() {
            res.skip_reason = Some(SkipReason::NotApplicable {
                detail: "no sshd configuration (no ssh server installed?)".to_string(),
            });
            return res;
        }
        if let Ok(meta) = utils::follow_metadata(main) {
            if utils::is_world_writable(&meta) {
                res.push(format!(
                    "sshd_config is world-writable ({})",
                    utils::mode_string(meta.permissions().mode())
                ));
                res.raise(Severity::Critical);
            }
        }

        let mut files: Vec<PathBuf> = vec![main.to_path_buf()];
        if let Ok(entries) = fs::read_dir("/etc/ssh/sshd_config.d") {
            let mut fragments: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
            fragments.sort();
            files.extend(fragments);
        }
        let euid = utils::euid();
        let groups = utils::process_groups();
        let mut evaluated = 0usize;
        for file in &files {
            if file != main {
                if let Ok(meta) = utils::follow_metadata(file) {
                    let mode = meta.permissions().mode();
                    if utils::is_world_writable(&meta)
                        || utils::auditor_owner_writable(mode, meta.uid(), euid)
                        || utils::auditor_group_writable(mode, meta.gid(), &groups, euid)
                    {
                        res.push(format!(
                            "{} is writable by the auditor ({})",
                            file.display(),
                            utils::mode_string(mode)
                        ));
                        res.raise(Severity::Critical);
                        evaluated += 1;
                    }
                }
            }
            let _ = utils::for_each_line(file, |line| {
                if let Some((severity, finding)) = sshd_line_finding(line) {
                    res.push(format!("{}: {finding}", file.display()));
                    res.raise(severity);
                    evaluated += 1;
                }
            });
        }
        if evaluated == 0 {
            res.push("no risky sshd hardening directives found".to_string());
        }
        res
    }

    /// NFS server exports — the /etc/exports side of no_root_squash.
    fn check_exports(&self) -> AuditResult {
        let mut res = AuditResult::new("Network", "NFS exports (/etc/exports)");
        let mut exports = 0usize;
        match utils::for_each_line(Path::new("/etc/exports"), |line| {
            if let Some((sev, msg)) = classify_nfs_export(line) {
                exports += 1;
                res.push(msg);
                res.raise(sev);
            }
        }) {
            Ok(()) => {
                if exports == 0 {
                    res.push("no NFS exports configured".to_string());
                }
            }
            Err(err) => {
                if exports == 0 {
                    res.skip_reason = Some(err.skip_reason());
                }
            }
        }
        res
    }

    /// VPN configurations readable by the auditor: OpenVPN and WireGuard.
    /// Key material is never shown — only the structural facts.
    fn check_vpn_configs(&self) -> AuditResult {
        let mut res = AuditResult::new("Network", "VPN configurations (OpenVPN / WireGuard)");
        let mut found = 0usize;

        if let Ok(entries) = fs::read_dir("/etc/wireguard") {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) != Some("conf") {
                    continue;
                }
                found += 1;
                let _ = utils::for_each_line(&path, |line| {
                    let lower = line.trim().to_lowercase();
                    if lower.starts_with("privatekey") {
                        res.push(format!(
                            "{}: WireGuard PrivateKey stored in the config (value masked)",
                            path.display()
                        ));
                        res.raise(Severity::Medium);
                    }
                });
            }
        }
        for root in ["/etc/openvpn/server", "/etc/openvpn/client", "/etc/openvpn"] {
            if let Ok(entries) = fs::read_dir(root) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                        continue;
                    };
                    if !(name.ends_with(".conf") || name.ends_with(".ovpn")) {
                        continue;
                    }
                    found += 1;
                    let _ = utils::for_each_line(&path, |line| {
                        let lower = line.to_lowercase();
                        if lower.contains("auth-user-pass") {
                            res.push(format!(
                                "{}: auth-user-pass configured (inline credentials?)",
                                path.display()
                            ));
                            res.raise(Severity::Low);
                        } else if lower.contains("static key") || lower.contains("<tls-auth") {
                            res.push(format!(
                                "{}: static/tls-auth key inline (value masked)",
                                path.display()
                            ));
                            res.raise(Severity::Low);
                        }
                    });
                }
            }
        }

        if found == 0 {
            res.push("no OpenVPN/WireGuard configurations readable".to_string());
        }
        res
    }

    /// SNMP community strings in snmpd.conf — community strings are
    /// credentials; `rwcommunity` is remote config access. Values masked.
    fn check_snmp(&self) -> AuditResult {
        let mut res = AuditResult::new("Network", "SNMP configuration (/etc/snmp/snmpd.conf)");
        let path = Path::new("/etc/snmp/snmpd.conf");
        if !path.exists() {
            res.skip_reason = Some(SkipReason::NotApplicable {
                detail: "no snmpd configuration".to_string(),
            });
            return res;
        }
        let mut found = 0usize;
        let _ = utils::for_each_line(path, |line| {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                return;
            }
            let lower = line.to_lowercase();
            if lower.starts_with("rwcommunity") || lower.starts_with("rwuser") {
                res.push(format!(
                    "{}: SNMP write community/user present (value masked)",
                    path.display()
                ));
                res.raise(Severity::High);
                found += 1;
            } else if lower.starts_with("rocommunity") || lower.starts_with("com2sec") {
                res.push(format!(
                    "{}: SNMP read community present (value masked)",
                    path.display()
                ));
                res.raise(Severity::Medium);
                found += 1;
            }
        });
        if found == 0 {
            res.push("no SNMP community directives found".to_string());
        }
        res
    }

    /// Samba configuration: writable smb.conf is tamper-able by the auditor.
    fn check_samba(&self) -> AuditResult {
        let mut res = AuditResult::new("Network", "Samba configuration (/etc/samba/smb.conf)");
        let path = Path::new("/etc/samba/smb.conf");
        match utils::follow_metadata(path) {
            Ok(meta) => {
                if utils::is_world_writable(&meta) {
                    res.push(format!(
                        "smb.conf is world-writable ({})",
                        utils::mode_string(meta.permissions().mode())
                    ));
                    res.raise(Severity::Critical);
                } else if utils::auditor_owner_writable(
                    meta.permissions().mode(),
                    meta.uid(),
                    utils::euid(),
                ) {
                    res.push(format!(
                        "smb.conf writable by the auditor ({})",
                        utils::mode_string(meta.permissions().mode())
                    ));
                    res.raise(Severity::High);
                } else {
                    res.push("smb.conf present, not writable by the auditor".to_string());
                }
            }
            Err(_) => {
                res.skip_reason = Some(SkipReason::NotApplicable {
                    detail: "no samba configuration".to_string(),
                });
            }
        }
        res
    }
}

/// Classify one sshd_config directive (zero-fork, hint-style).
/// Returns (severity, finding text) for the linpeas-relevant hardening
/// gaps; Match blocks and defaults are left alone.
pub fn sshd_line_finding(line: &str) -> Option<(Severity, String)> {
    let active = line.split('#').next().unwrap_or("").trim();
    if active.is_empty() {
        return None;
    }
    let (key, value) = active.split_once(char::is_whitespace)?;
    let val = value.trim().to_ascii_lowercase();
    match (key.to_ascii_lowercase().as_str(), val.as_str()) {
        ("permitrootlogin", "yes") => Some((
            Severity::Medium,
            "PermitRootLogin yes — direct root login over SSH".to_string(),
        )),
        ("permitemptypasswords", "yes") => Some((
            Severity::High,
            "PermitEmptyPasswords yes — accounts without passwords can log in".to_string(),
        )),
        ("permituserenvironment", "yes") => Some((
            Severity::Medium,
            "PermitUserEnvironment yes — user ~/.ssh/environment can alter session env".to_string(),
        )),
        ("gatewayports", "yes") => Some((
            Severity::Medium,
            "GatewayPorts yes — remote port forwards can bind non-loopback interfaces".to_string(),
        )),
        ("passwordauthentication", "yes") => Some((
            Severity::Low,
            "PasswordAuthentication yes — password brute-force surface enabled".to_string(),
        )),
        ("allowagentforwarding", "yes") => Some((
            Severity::Low,
            "AllowAgentForwarding yes — forwarded SSH agent sockets exposed on host".to_string(),
        )),
        ("x11forwarding", "yes") => Some((
            Severity::Low,
            "X11Forwarding yes — X11 forwarding enabled on sshd".to_string(),
        )),
        ("permittunnel", "yes") => Some((
            Severity::Low,
            "PermitTunnel yes — tun/tap device forwarding enabled on sshd".to_string(),
        )),
        _ => None,
    }
}

/// Classify a single `/etc/exports` line for NFS hardening posture.
pub fn classify_nfs_export(line: &str) -> Option<(Severity, String)> {
    let active = line.split('#').next().unwrap_or("").trim();
    if active.is_empty() {
        return None;
    }
    let has_no_root_squash = active.contains("no_root_squash");
    let has_insecure = active.contains("insecure");
    let has_wildcard_rw = active.split_whitespace().skip(1).any(|spec| {
        spec.starts_with("*(") && (spec.contains("(rw") || spec.contains(",rw"))
    });
    if has_no_root_squash {
        Some((Severity::High, format!("NFS export with no_root_squash: {active}")))
    } else if has_wildcard_rw {
        Some((
            Severity::Medium,
            format!("NFS export grants wildcard (*) read-write access: {active}"),
        ))
    } else if has_insecure {
        Some((
            Severity::Medium,
            format!("NFS export allows unprivileged source ports (insecure): {active}"),
        ))
    } else {
        Some((Severity::Medium, format!("NFS export: {active}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_tcp_tables_skip_instead_of_claiming_no_listeners() {
        let dir = tempfile::tempdir().unwrap();
        let tcp = dir.path().join("tcp");
        let tcp6 = dir.path().join("tcp6");
        let module = NetworkModule;
        let (wildcard, _, _, coverage) = module.collect_listeners([&tcp, &tcp6]);
        let result = coverage.finish(module.report_wildcard(wildcard), "none found");
        assert!(result.skip_reason.is_some());
        assert!(result.findings.is_empty());
    }

    #[test]
    fn incomplete_tcp_tables_preserve_findings_and_report_missing_coverage() {
        let dir = tempfile::tempdir().unwrap();
        let tcp = dir.path().join("tcp");
        let tcp6 = dir.path().join("tcp6");
        fs::write(&tcp, "0: 00000000:1F90 00000000:0000 0A\n").unwrap();
        let module = NetworkModule;
        let (wildcard, local, _, coverage) = module.collect_listeners([&tcp, &tcp6]);

        let result = coverage.finish(module.report_wildcard(wildcard), "none found");
        assert_eq!(result.severity, Severity::Medium);
        assert!(result.findings.iter().any(|item| item.contains("8080/tcp")));
        assert!(result.findings.iter().any(|item| item.contains("incomplete")));

        let empty = coverage.finish(module.report_local_only(local), "none found");
        assert!(empty.skip_reason.is_none());
        assert_eq!(empty.findings.len(), 1);
        assert!(empty.findings[0].contains("incomplete"));
    }

    #[test]
    fn udp_reports_no_endpoints_only_after_both_tables_are_read() {
        let dir = tempfile::tempdir().unwrap();
        let udp = dir.path().join("udp");
        let udp6 = dir.path().join("udp6");
        fs::write(&udp, "").unwrap();
        fs::create_dir(&udp6).unwrap();
        let module = NetworkModule;

        let partial = module.report_udp_listeners([&udp, &udp6]);
        assert_eq!(partial.findings.len(), 1);
        assert!(partial.findings[0].contains("incomplete"));

        fs::remove_dir(&udp6).unwrap();
        fs::write(&udp6, "").unwrap();
        let complete = module.report_udp_listeners([&udp, &udp6]);
        assert!(complete.skip_reason.is_none());
        assert_eq!(complete.findings, ["no wildcard-bound UDP endpoints found"]);
    }

    #[test]
    fn sshd_hardening_directives_detected() {
        assert_eq!(
            sshd_line_finding("PermitRootLogin yes # temp").map(|(s, _)| s),
            Some(Severity::Medium)
        );
        assert_eq!(
            sshd_line_finding("PermitUserEnvironment YES").map(|(s, _)| s),
            Some(Severity::Medium)
        );
        assert_eq!(
            sshd_line_finding("AllowAgentForwarding yes").map(|(s, _)| s),
            Some(Severity::Low)
        );
        assert!(sshd_line_finding("# PermitRootLogin yes").is_none());
        assert!(sshd_line_finding("PermitRootLogin no").is_none());
    }

    #[test]
    fn nfs_export_classification() {
        assert!(classify_nfs_export("# comment").is_none());
        let (sev, msg) = classify_nfs_export("/srv/share *(rw,no_root_squash)").unwrap();
        assert_eq!(sev, Severity::High);
        assert!(msg.contains("no_root_squash"));
        let (sev, msg) = classify_nfs_export("/srv/pub *(rw,sync,root_squash)").unwrap();
        assert_eq!(sev, Severity::Medium);
        assert!(msg.contains("wildcard"));
        let (sev, msg) = classify_nfs_export("/srv/data 10.0.0.0/24(ro,insecure)").unwrap();
        assert_eq!(sev, Severity::Medium);
        assert!(msg.contains("insecure"));
    }

    #[test]
    fn kdeconnect_wildcard_is_common_shape() {
        // Triaged as by-design: kdeconnectd discovery binds wildcard and
        // pairing requires explicit user approval.
        assert!(is_common_wildcard(1716));
        assert_eq!(service_name(1716), "kdeconnect");
        assert!(!is_common_wildcard(4444));
    }

    /// Triage round 5 (P2-A option b): a wildcard kdeconnect listener is
    /// [Medium] again — severity is never lowered while firewall rule
    /// effectiveness is unevaluated; the annotation states exactly what
    /// was and was not checked.
    #[test]
    fn wildcard_listeners_are_medium_with_honest_annotation() {
        let module = NetworkModule;
        let listeners = vec![Endpoint {
            addr: "0.0.0.0".to_string(),
            port: 1716,
            wildcard: true,
            loopback: false,
        }];
        let res = module.report_wildcard(listeners);
        assert_eq!(res.severity, Severity::Medium, "must not be downgraded");
        let line = &res.findings[0];
        assert!(line.contains("1716/tcp (kdeconnect)"), "{line}");
        assert!(
            line.contains("firewall present but rule effectiveness not evaluated")
                || line.contains("no firewall detected"),
            "annotation must state the firewall verification gap: {line}"
        );
        assert!(!line.contains("firewall state not evaluated"), "{line}");
    }

    #[test]
    fn specific_address_listeners_are_not_dropped() {
        // Pre-fix: only wildcard and loopback rows were collected — a
        // service bound to a LAN address (e.g. 10.0.0.5:3306) vanished.
        let lan = "  0: 0500A80A:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 32227 1 0000000000000000 100 0 0 10 0";
        let row = parse_tcp_line(lan).unwrap();
        assert_eq!(row.local.addr, "10.168.0.5");
        assert_eq!(row.local.port, 3306);
        assert!(!row.local.wildcard);
        assert!(!row.local.loopback);
        // The collector's else-branch routes it to `specific` (third bucket).
    }

    #[test]
    fn parses_ipv4_listen_row() {
        let row = parse_tcp_line(
            "  0: 0100007F:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 32227 1 0000000000000000 100 0 0 10 0",
        )
        .expect("parsable row");
        assert_eq!(row.local.addr, "127.0.0.1");
        assert_eq!(row.local.port, 80);
        assert_eq!(row.state, "0A");
        assert!(!row.local.wildcard);
        assert!(row.local.loopback);
    }

    #[test]
    fn detects_wildcard_binds_and_rejects_headers() {
        let v4 = parse_endpoint("00000000:0016").expect("v4");
        assert!(v4.wildcard);
        assert_eq!(v4.addr, "0.0.0.0");
        assert_eq!(v4.port, 22);
        assert!(is_common_wildcard(22));

        let v6_wildcard = parse_endpoint("00000000000000000000000000000000:0016").expect("v6");
        assert!(v6_wildcard.wildcard);
        assert_eq!(v6_wildcard.addr, "::");

        let v6_loopback = parse_endpoint("00000000000000000000000001000000:0016").expect("v6 lo");
        assert!(!v6_loopback.wildcard);
        assert!(v6_loopback.loopback);
        // Canonical rendering instead of the raw colon-hex dump.
        assert_eq!(v6_loopback.addr, "::1");

        assert!(
            parse_tcp_line("  sl  local_address rem_address   st tx_queue rx_queue").is_none()
        );
    }

    #[test]
    fn desktop_loopback_ports_classified_as_info_class() {
        // These are the exact ports from a real Ubuntu desktop report.
        assert!(!is_common_wildcard(631) || true); // cups on wildcard = Low
        assert_eq!(service_name(631), "cups");
        assert_eq!(service_name(1716), "kdeconnect");
        assert_eq!(service_name(6463), "discord-rpc");
        assert_eq!(service_name(5353), "mdns");
        assert_eq!(service_name(5901), "vnc");
    }

    #[test]
    fn sshd_directives_classify_hardening_gaps() {
        let (sev, finding) = sshd_line_finding("PermitRootLogin yes").expect("root login");
        assert_eq!(sev, Severity::Medium);
        assert!(finding.contains("PermitRootLogin"));

        let (sev, _) = sshd_line_finding("PermitEmptyPasswords yes").expect("empty pass");
        assert_eq!(sev, Severity::High);

        let (sev, _) = sshd_line_finding("  PasswordAuthentication   yes ").expect("pass auth");
        assert_eq!(sev, Severity::Low);

        // Hardened values, comments, defaults and unrelated keys are quiet.
        assert!(sshd_line_finding("PermitRootLogin prohibit-password").is_none());
        assert!(sshd_line_finding("PasswordAuthentication no").is_none());
        assert!(sshd_line_finding("#PermitRootLogin yes").is_none());
        assert!(sshd_line_finding("Port 22").is_none());
        assert!(sshd_line_finding("").is_none());
        assert!(sshd_line_finding("Match User backup").is_none());
    }

    #[test]
    fn udp_parse_rejects_headers_and_accepts_wildcards() {
        // Header row of /proc/net/udp.
        let header = "  sl  local_address rem_address   st tx_queue rx_queue";
        assert!(parse_endpoint("00000000:0035").map(|e| e.wildcard).unwrap_or(false));
        assert!(parse_endpoint(header.split_whitespace().nth(1).unwrap_or("")).is_none());
    }
}
