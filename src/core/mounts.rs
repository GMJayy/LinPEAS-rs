//! Mount-table awareness, parsed once from `/proc/mounts` and cached
//! process-wide (`MountTable::global()`).
//!
//! Mount options change the meaning of file-level findings: SUID bits are
//! ignored on `nosuid` mounts, executables cannot run on `noexec` mounts,
//! and world-writable bits are inert on read-only mounts. Longest-prefix
//! matching picks the most specific mount for a path (bind mounts and
//! submounts override their parent).

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use crate::core::utils;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountEntry {
    pub device: String,
    pub mount_point: PathBuf,
    pub fstype: String,
    pub options: Vec<String>,
}

/// Parsed view of /proc/mounts. An empty table is a valid state (unreadable
/// /proc) — every query then returns "no flags", so callers never downgrade
/// a finding based on missing information.
#[derive(Debug, Clone, Default)]
pub struct MountTable {
    entries: Vec<MountEntry>,
}

impl MountTable {
    /// Parse the textual form of /proc/mounts (also used by tests).
    pub fn parse(content: &str) -> MountTable {
        let mut entries = Vec::new();
        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let mut fields = line.split_whitespace();
            let (Some(device), Some(mount_point), Some(fstype)) =
                (fields.next(), fields.next(), fields.next())
            else {
                continue;
            };
            let options: Vec<String> = fields
                .next()
                .unwrap_or("")
                .split(',')
                .filter(|o| !o.is_empty())
                .map(str::to_string)
                .collect();
            entries.push(MountEntry {
                device: unescape_octal(device),
                mount_point: PathBuf::from(unescape_octal(mount_point)),
                fstype: fstype.to_string(),
                options,
            });
        }
        // Later entries in /proc/mounts override earlier stacked mounts on
        // the same mount point. Reversing before the stable length sort
        // ensures the active (last) mount wins ties while longest-prefix
        // matching still picks the most specific mount for any path.
        entries.reverse();
        entries.sort_by_key(|entry| std::cmp::Reverse(entry.mount_point.as_os_str().len()));
        MountTable { entries }
    }

    /// Load from /proc/mounts. Read errors degrade to an empty table.
    pub fn load() -> MountTable {
        match utils::read_small(Path::new("/proc/mounts"), 1024 * 1024) {
            Ok(content) => MountTable::parse(&content),
            Err(_) => MountTable::default(),
        }
    }

    /// Process-wide, parsed-once mount table ("dijalankan sekali di awal
    /// eksekusi dan disimpan di memori").
    pub fn global() -> &'static MountTable {
        static TABLE: OnceLock<MountTable> = OnceLock::new();
        TABLE.get_or_init(MountTable::load)
    }

    /// The most specific mount containing `path` (longest prefix wins).
    pub fn mount_for(&self, path: &Path) -> Option<&MountEntry> {
        self.entries
            .iter()
            .find(|entry| path.starts_with(&entry.mount_point))
    }

    /// The security-relevant flags in effect for `path`.
    pub fn flags_for(&self, path: &Path) -> Vec<&'static str> {
        let Some(entry) = self.mount_for(path) else {
            return Vec::new();
        };
        let mut flags = Vec::new();
        if entry.options.iter().any(|o| o == "nosuid") {
            flags.push("nosuid");
        }
        if entry.options.iter().any(|o| o == "noexec") {
            flags.push("noexec");
        }
        if entry.options.iter().any(|o| o == "ro") {
            flags.push("ro");
        }
        flags
    }

    pub fn has_flag(&self, path: &Path, flag: &str) -> bool {
        self.flags_for(path).contains(&flag)
    }
}

/// Decode /proc/mounts octal escapes (`\040` space, `\011` tab, `\012`
/// newline, `\134` backslash). Non-escaped multi-byte UTF-8 passes through.
pub fn unescape_octal(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut skip_until = 0usize;
    for (idx, ch) in s.char_indices() {
        if idx < skip_until {
            continue;
        }
        if ch == '\\' && bytes.len() >= idx + 4 {
            let digits = &bytes[idx + 1..idx + 4];
            if digits.iter().all(|d| (b'0'..=b'7').contains(d)) {
                let oct = ((digits[0] - b'0') as u32) << 6
                    | ((digits[1] - b'0') as u32) << 3
                    | ((digits[2] - b'0') as u32);
                match char::from_u32(oct) {
                    Some(decoded) => {
                        out.push(decoded);
                        skip_until = idx + 4;
                        continue;
                    }
                    None => out.push(ch), // invalid escape — keep literally
                }
            }
        }
        out.push(ch);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
/dev/sda1 / ext4 rw,relatime 0 0
proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0
tmpfs /mnt/usb tmpfs rw,nosuid,noexec 0 0
/dev/sdb1 /media/My\\040Disk ext4 ro 0 0
";

    #[test]
    fn parses_mount_entries() {
        let table = MountTable::parse(SAMPLE);
        assert_eq!(table.entries.len(), 4);
        let root = table.mount_for(Path::new("/usr/bin/passwd")).unwrap();
        assert_eq!(root.fstype, "ext4");
        assert!(root.options.iter().any(|o| o == "rw"));
    }

    #[test]
    fn longest_prefix_wins() {
        let table = MountTable::parse(SAMPLE);
        let flags = table.flags_for(Path::new("/mnt/usb/tool"));
        assert_eq!(flags, vec!["nosuid", "noexec"]);
        // Falls back to the root mount for everything else.
        assert_eq!(table.flags_for(Path::new("/usr/bin")), Vec::<&str>::new());
    }

    #[test]
    fn security_flags_are_detected() {
        let table = MountTable::parse(SAMPLE);
        assert!(table.has_flag(Path::new("/mnt/usb"), "nosuid"));
        assert!(table.has_flag(Path::new("/mnt/usb"), "noexec"));
        assert!(table.has_flag(Path::new("/media/My Disk"), "ro"));
        assert!(!table.has_flag(Path::new("/mnt/usb"), "ro"));
    }

    #[test]
    fn unescapes_octal_sequences() {
        assert_eq!(unescape_octal("/media/My\\040Disk"), "/media/My Disk");
        assert_eq!(unescape_octal("a\\011b"), "a\tb");
        assert_eq!(unescape_octal("x\\134y"), "x\\y");
        assert_eq!(unescape_octal("plain"), "plain");
        // Truncated / invalid escapes stay literal.
        assert_eq!(unescape_octal("tail\\"), "tail\\");
        assert_eq!(unescape_octal("\\999"), "\\999");
    }

    #[test]
    fn empty_table_is_safe() {
        let table = MountTable::parse("");
        assert!(table.mount_for(Path::new("/")).is_none());
        assert_eq!(table.flags_for(Path::new("/usr/bin/vim")), Vec::<&str>::new());
    }

    #[test]
    fn component_wise_prefix_matching() {
        let table = MountTable::parse("/dev/x /mnt ext4 rw 0 0\n");
        // /mnt2 is NOT under /mnt.
        assert!(table.mount_for(Path::new("/mnt2/data")).is_none());
    }

    #[test]
    fn stacked_mounts_prefer_later_entry() {
        let stacked = "/dev/sda1 /tmp ext4 rw 0 0\ntmpfs /tmp tmpfs rw,nosuid,noexec 0 0\n";
        let table = MountTable::parse(stacked);
        assert!(table.has_flag(Path::new("/tmp/tool"), "nosuid"));
        assert!(table.has_flag(Path::new("/tmp/tool"), "noexec"));
    }
}
