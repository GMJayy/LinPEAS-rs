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
    ("lua", "`os.execute('/bin/sh')` spawns a root shell"),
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
    ("unzip", "spawn shell via test-program hooks"),
    ("gzip", "hook tricks run commands"),
    ("bzip2", "hook tricks run commands"),
    ("xz", "hook tricks run commands"),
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
