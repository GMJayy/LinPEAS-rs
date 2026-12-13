//! Static GTFOBins subset used to classify SUID/SGID binaries and
//! passwordless sudo grants.
//!
//! This is a deliberately conservative table: only entries that GTFOBins
//! documents as yielding shell / root-level file access are listed, so a
//! match is a *high-signal* finding rather than a heuristic. The table is
//! `const` — no network lookups, no data files.

use std::collections::HashSet;
use std::sync::OnceLock;

/// `(binary basename, technique hint)` pairs.
pub const GTFOBINS: &[(&str, &str)] = &[
    ("bash", "-p flag spawns a root shell"),
    ("sh", "-p flag spawns a root shell"),
    ("ash", "spawns a root shell"),
    ("dash", "spawns a root shell"),
    ("zsh", "spawns a root shell"),
    ("ksh", "spawns a root shell"),
    ("csh", "spawns a root shell"),
    ("tcsh", "spawns a root shell"),
    ("busybox", "applets include a root shell"),
    ("env", "`env /bin/sh -p` spawns a root shell"),
    ("find", "`-exec /bin/sh -p ;` spawns a root shell"),
    ("awk", "`'BEGIN {system(\"/bin/sh\")}'` spawns a root shell"),
    ("gawk", "`'BEGIN {system(\"/bin/sh\")}'` spawns a root shell"),
    ("mawk", "`'BEGIN {system(\"/bin/sh\")}'` spawns a root shell"),
    ("nawk", "`'BEGIN {system(\"/bin/sh\")}'` spawns a root shell"),
    ("perl", "`-e 'exec \"/bin/sh\"'` spawns a root shell"),
    ("python", "`-c 'import os; os.execl(...)'` spawns a root shell"),
    ("python2", "`-c 'import os; os.execl(...)'` spawns a root shell"),
    ("python3", "`-c 'import os; os.execl(...)'` spawns a root shell"),
    ("ruby", "`-e 'exec \"/bin/sh\"'` spawns a root shell"),
    ("php", "`-r 'system(\"/bin/sh\");'` spawns a root shell"),
    ("node", "`-e 'require(\"child_process\").spawn(...)'` spawns a root shell"),
    ("lua", "os.execute('/bin/sh') spawns a root shell"),
    ("less", "`!sh` shell escape"),
    ("more", "`!sh` shell escape"),
    ("man", "`!sh` shell escape"),
    ("vi", "`:!sh` shell escape"),
    ("vim", "`:!sh` shell escape"),
    ("view", "`:!sh` shell escape"),
    ("vimdiff", "`:!sh` shell escape"),
    ("ed", "`!sh` shell escape"),
    ("sed", "`e` command executes external commands"),
    ("tar", "`--to-command` runs arbitrary commands"),
    ("cpio", "`--to-command` runs arbitrary commands"),
    ("zip", "spawn shell via test-program hooks"),
    // GTFOBins documents unzip only for SUID-bit PRESERVATION (`unzip -K`
    // keeps the +s bit of archived files); it has no shell/test-hook
    // technique — the old hint was copied from the zip entry.
    ("unzip", "`unzip -K` preserves the SUID bit of archived files"),
    // gzip/bzip2/xz are FILE-READ primitives on GTFOBins, not command
    // execution — the hint must not claim shell access.
    ("gzip", "reads arbitrary files via `gzip -cd` (file read, no shell)"),
    ("bzip2", "reads arbitrary files via `bzip2 -cd` (file read, no shell)"),
    ("xz", "reads arbitrary files via `xz -cd` (file read, no shell)"),
    ("cp", "copy/overwrite root-owned files (e.g. /etc/passwd)"),
    ("mv", "move/overwrite root-owned files (e.g. /etc/passwd)"),
    ("dd", "write arbitrary root-owned files"),
    ("tee", "append into root-owned files"),
    ("chmod", "change permissions of root-owned files"),
    ("chown", "take ownership of root-owned files"),
    ("chgrp", "change group of root-owned files"),
    ("nmap", "`--script` executes attacker-controlled Lua"),
    ("docker", "mount the host filesystem into a privileged container"),
    ("tmux", "SUID session daemon operates as root"),
    ("screen", "SUID session daemon operates as root"),
    ("gdb", "can exec arbitrary programs as root"),
    ("strace", "can exec arbitrary programs as root"),
    ("ltrace", "can exec arbitrary programs as root"),
    ("ld.so", "`ld.so /bin/sh -p` spawns a root shell"),
    ("ld-linux-x86-64.so.2", "`ld.so /bin/sh -p` spawns a root shell"),
    ("ld-linux.so.2", "`ld.so /bin/sh -p` spawns a root shell"),
    ("xargs", "runs arbitrary commands"),
    ("watch", "repeatedly executes a command as root"),
    ("apt", "`apt changelog apt` pager or Pre-Invoke hook spawns a root shell"),
    ("apt-get", "`-o APT::Update::Pre-Invoke::=/bin/sh` spawns a root shell"),
    ("dpkg", "`dpkg -l` pager or custom package postinst runs as root"),
    ("rpm", r#"`--eval '%{lua:os.execute("/bin/sh")}'` spawns a root shell"#),
    ("yum", "custom plugin or local RPM runs commands as root"),
    ("dnf", "local RPM install runs arbitrary commands as root"),
    ("git", "`git -p help` pager spawns a root shell"),
    ("systemctl", "pager escape or malicious unit file runs as root"),
    ("journalctl", "pager `!sh` escape spawns a root shell"),
    ("nano", "`^R^X` command execution spawns a root shell"),
    ("rsync", "`-e 'sh -c ...'` runs arbitrary commands as root"),
    ("socat", "`exec:/bin/sh` spawns a root shell"),
    ("openssl", "reads/writes arbitrary root-owned files or spawns reverse shell"),
    ("pip", "installing a local setup.py executes arbitrary code as root"),
    ("pip3", "installing a local setup.py executes arbitrary code as root"),
    ("mysql", r"`\! /bin/sh` spawns a root shell"),
    ("psql", r"`\! /bin/sh` spawns a root shell"),
    ("sqlite3", "`.shell /bin/sh` spawns a root shell"),
    ("chroot", "`chroot / /bin/sh` spawns a root shell"),
    ("capsh", "`capsh --` spawns a root shell"),
    ("unshare", "`unshare /bin/sh` spawns a root shell"),
];

/// Look up a binary basename in the GTFOBins table.
pub fn gtfo_hint(bin: &str) -> Option<&'static str> {
    GTFOBINS.iter().find(|(name, _)| *name == bin).map(|(_, hint)| *hint)
}

/// Static `HashSet` view of the table — O(1) membership tests for the risk
/// scorer, initialized once.
pub fn gtfo_bins_set() -> &'static HashSet<&'static str> {
    static SET: OnceLock<HashSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| GTFOBINS.iter().map(|(name, _)| *name).collect())
}

/// True when `bin` appears in the GTFOBins table.
pub fn is_gtfo_bin(bin: &str) -> bool {
    gtfo_bins_set().contains(bin)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_known_entries() {
        assert!(gtfo_hint("bash").is_some());
        assert!(gtfo_hint("vim").is_some());
        assert!(gtfo_hint("ld-linux-x86-64.so.2").is_some());
        assert!(gtfo_hint("passwd").is_none());
        assert!(gtfo_hint("definitely-not-a-binary").is_none());
    }

    #[test]
    fn table_has_no_duplicate_names() {
        let mut names: Vec<&str> = GTFOBINS.iter().map(|(n, _)| *n).collect();
        names.sort_unstable();
        let len = names.len();
        names.dedup();
        assert_eq!(names.len(), len, "duplicate GTFOBins entry");
    }
}
