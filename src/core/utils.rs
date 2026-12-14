//! Safe filesystem helpers — the "no forking" toolbox.
//!
//! Everything reads directly through `std::fs` (+ `libc` for ids, groups and
//! xattrs). Readers are streaming (`BufReader`), so scanning logs or large
//! configs never buffers whole files in memory. All fallible helpers return
//! [`AuditError`], which audit modules convert into `SkipReason`s.

use std::collections::HashMap;
use std::ffi::CString;
use std::fs::{self, File, Metadata};
use std::io::{BufRead, BufReader};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::OnceLock;

use crate::core::types::AuditError;

/// Permission bits (see stat(2)); explicit constants instead of libc macros.
pub const SUID: u32 = 0o4000;
pub const SGID: u32 = 0o2000;
pub const STICKY: u32 = 0o1000;
/// "other" write bit.
pub const WORLD_WRITE: u32 = 0o002;

/// True when the process runs with effective uid 0.
pub fn is_root() -> bool {
    // SAFETY: `geteuid` is a trivial libc wrapper without preconditions.
    unsafe { libc::geteuid() == 0 }
}

/// Current effective uid (useful in the report header).
pub fn euid() -> u32 {
    // SAFETY: see `is_root`.
    unsafe { libc::geteuid() }
}

/// All group ids the process belongs to (supplementary groups), always
/// including the effective gid. Falls back to `[egid]` on any failure.
pub fn process_groups() -> Vec<u32> {
    // SAFETY: first call queries the required buffer size; the second call
    // writes exactly `n` entries into a buffer of that size.
    unsafe {
        let n = libc::getgroups(0, std::ptr::null_mut());
        if n <= 0 {
            return vec![libc::getegid() as u32];
        }
        let n = n as usize;
        let mut buf: Vec<libc::gid_t> = vec![0; n];
        let written = libc::getgroups(n as libc::c_int, buf.as_mut_ptr());
        if written < 0 {
            return vec![libc::getegid() as u32];
        }
        buf.truncate(written as usize);
        let mut gids: Vec<u32> = buf.into_iter().map(|g| g as u32).collect();
        let egid = libc::getegid() as u32;
        if !gids.contains(&egid) {
            gids.push(egid);
        }
        gids.sort_unstable();
        gids
    }
}

/// Resolve a group id to its name via /etc/group (`None` when unknown).
pub fn group_name(gid: u32) -> Option<String> {
    let mut name = None;
    let _ = for_each_line(Path::new("/etc/group"), |line| {
        let mut fields = line.trim().split(':');
        let gname = fields.next().unwrap_or("");
        let gid_field = fields.nth(1).unwrap_or("");
        if gid_field == gid.to_string() {
            name = Some(gname.to_string());
        }
    });
    name
}

/// The whole /etc/group member database, parsed once (`gid -> usernames`).
pub fn group_db() -> &'static HashMap<u32, Vec<String>> {
    static DB: OnceLock<HashMap<u32, Vec<String>>> = OnceLock::new();
    DB.get_or_init(|| {
        let mut db: HashMap<u32, Vec<String>> = HashMap::new();
        let _ = for_each_line(Path::new("/etc/group"), |line| {
            let mut fields = line.trim().split(':');
            let _name = fields.next();
            let _pass = fields.next();
            let gid = fields.next().and_then(|g| g.parse::<u32>().ok());
            if let Some(gid) = gid {
                let members: Vec<String> = fields
                    .next()
                    .unwrap_or("")
                    .split(',')
                    .filter(|m| !m.is_empty())
                    .map(str::to_string)
                    .collect();
                db.entry(gid).or_default().extend(members);
            }
        });
        db
    })
}

/// `uid -> username` from /etc/passwd, parsed once.
pub fn passwd_name_db() -> &'static HashMap<u32, String> {
    static DB: OnceLock<HashMap<u32, String>> = OnceLock::new();
    DB.get_or_init(|| {
        match read_passwd_entries() {
            Ok(entries) => entries
                .into_iter()
                .map(|e| (e.uid, e.name))
                .collect(),
            Err(_) => HashMap::new(),
        }
    })
}

/// `gid -> [primary-member uids]` from /etc/passwd, parsed once. Users whose
/// *primary* group is `gid` are never listed in /etc/group — the only way to
/// know they can exercise group permissions is the passwd database.
fn passwd_gid_db() -> &'static HashMap<u32, Vec<u32>> {
    static DB: OnceLock<HashMap<u32, Vec<u32>>> = OnceLock::new();
    DB.get_or_init(|| {
        let mut db: HashMap<u32, Vec<u32>> = HashMap::new();
        match read_passwd_entries() {
            Ok(entries) => {
                for entry in entries {
                    db.entry(entry.gid).or_default().push(entry.uid);
                }
            }
            Err(_) => {}
        }
        db
    })
}

/// True when `gid` reaches at least one user other than `owner_uid` — via
/// supplementary members in /etc/group *or* any account whose primary group
/// is `gid`. Private-user-group shapes return `false`.
pub fn group_has_foreign_members(gid: u32, owner_uid: u32) -> bool {
    let members = group_db().get(&gid).cloned().unwrap_or_default();
    let primary_uids = passwd_gid_db().get(&gid).cloned().unwrap_or_default();
    let owner_name = passwd_name_db().get(&owner_uid).cloned();
    group_has_foreign_members_in(&members, &primary_uids, owner_uid, owner_name.as_deref())
}

/// Pure core of [`group_has_foreign_members`]: supplementary /etc/group
/// members plus primary-GID accounts, compared against the owner.
pub fn group_has_foreign_members_in(
    members: &[String],
    primary_uids: &[u32],
    owner_uid: u32,
    owner_name: Option<&str>,
) -> bool {
    members.iter().any(|m| owner_name != Some(m.as_str()))
        || primary_uids.iter().any(|uid| *uid != owner_uid)
}

/// Owner-write access of the auditor to a file. Meaningless when the auditor
/// is root (root rewrites everything regardless of mode) — returns `false`
/// instead of flooding the report when run with elevated privileges.
pub fn auditor_owner_writable(mode: u32, owner_uid: u32, auditor_uid: u32) -> bool {
    auditor_uid != 0 && mode & 0o200 != 0 && owner_uid == auditor_uid
}

/// Group-write access of the auditor to a file, same root guard as
/// [`auditor_owner_writable`]: as root, group membership is irrelevant.
pub fn auditor_group_writable(
    mode: u32,
    file_gid: u32,
    auditor_groups: &[u32],
    auditor_uid: u32,
) -> bool {
    auditor_uid != 0 && mode & 0o020 != 0 && auditor_groups.contains(&file_gid)
}

/// `absolute path -> owning package` from `/var/lib/dpkg/info/*.list`,
/// built lazily on first use. A `security.capability` xattr set by a distro
/// package is by-design — the auditor only wants to flag capability files
/// NOT owned by a package. Empty map on non-dpkg hosts (rpm/apk/pacman).
pub fn dpkg_file_owners() -> &'static HashMap<String, String> {
    static DB: OnceLock<HashMap<String, String>> = OnceLock::new();
    DB.get_or_init(|| dpkg_file_owners_from(Path::new("/var/lib/dpkg/info")))
}

/// Testable core of [`dpkg_file_owners`]: scan one dpkg info directory.
pub fn dpkg_file_owners_from(info_dir: &Path) -> HashMap<String, String> {
    let mut db: HashMap<String, String> = HashMap::new();
    let Ok(entries) = fs::read_dir(info_dir) else {
        return db;
    };
    for entry in entries.flatten() {
        let fname = entry.file_name().to_string_lossy().to_string();
        let Some(list_name) = fname.strip_suffix(".list") else {
            continue;
        };
        // Strip the dpkg arch qualifier (`sudo:amd64` -> `sudo`).
        let pkg = list_name.split(':').next().unwrap_or(list_name).to_string();
        let _ = for_each_line(&entry.path(), |line| {
            let p = line.trim();
            if !p.is_empty() {
                db.insert(p.to_string(), pkg.clone());
            }
        });
    }
    db
}

/// Stream `path` line by line into `visit` — constant memory regardless of
/// file size. Use for logs and anything potentially large; use [`read_small`]
/// for tiny known-good configs.
///
/// Returns open and read errors. The visitor may already have received
/// partial content when a read fails.
pub fn for_each_line<F>(path: &Path, mut visit: F) -> Result<(), AuditError>
where
    F: FnMut(&str),
{
    let file = File::open(path).map_err(|e| AuditError::from_io(path, e))?;
    let mut reader = BufReader::new(file);
    // Byte-wise lines: `BufRead::lines()` yields Err(InvalidData) on the
    // first non-UTF-8 byte — common in old shell histories — which used to
    // abort the scan silently and hide every line after it. Decode each
    // line lossily instead and keep scanning.
    let mut buf = Vec::with_capacity(256);
    loop {
        buf.clear();
        if reader
            .read_until(b'\n', &mut buf)
            .map_err(|err| AuditError::from_io(path, err))?
            == 0
        {
            break;
        }
        if buf.last() == Some(&b'\n') {
            buf.pop();
        }
        if buf.last() == Some(&b'\r') {
            buf.pop();
        }
        visit(&String::from_utf8_lossy(&buf));
    }
    Ok(())
}

/// Read a *small* file fully, guarded by `max_bytes`. Intended for files
/// known to be tiny (`/etc/os-release`, `/proc/sys/kernel/*`).
pub fn read_small(path: &Path, max_bytes: u64) -> Result<String, AuditError> {
    let meta = fs::metadata(path).map_err(|e| AuditError::from_io(path, e))?;
    if meta.len() > max_bytes {
        return Err(AuditError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("file larger than the {max_bytes}-byte guard limit"),
            ),
        });
    }
    fs::read_to_string(path).map_err(|e| AuditError::from_io(path, e))
}

/// Read at most `max_bytes` raw bytes (binary-safe — used for
/// `/proc/<pid>/cmdline`, which is NUL-separated and may contain any byte).
pub fn read_bytes_small(path: &Path, max_bytes: usize) -> Result<Vec<u8>, AuditError> {
    let meta = fs::metadata(path).map_err(|e| AuditError::from_io(path, e))?;
    if meta.len() as usize > max_bytes {
        return Err(AuditError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("file larger than the {max_bytes}-byte guard limit"),
            ),
        });
    }
    fs::read(path).map_err(|e| AuditError::from_io(path, e))
}

/// `lstat` — metadata without following symlinks (never audit a symlink
/// target by accident).
pub fn symlink_metadata(path: &Path) -> Result<Metadata, AuditError> {
    fs::symlink_metadata(path).map_err(|e| AuditError::from_io(path, e))
}

/// `stat` following symlinks — the correct lens for permission findings on
/// targets that may be symlinks: a symlink's own lstat mode is always
/// `lrwxrwxrwx`, which is meaningless; what matters is the target.
pub fn follow_metadata(path: &Path) -> Result<Metadata, AuditError> {
    fs::metadata(path).map_err(|e| AuditError::from_io(path, e))
}

/// True when the setuid bit is set.
pub fn is_suid(meta: &Metadata) -> bool {
    meta.permissions().mode() & SUID != 0
}

/// True when the setgid bit is set.
pub fn is_sgid(meta: &Metadata) -> bool {
    meta.permissions().mode() & SGID != 0
}

/// True when writable by "other" users.
pub fn is_world_writable(meta: &Metadata) -> bool {
    meta.permissions().mode() & WORLD_WRITE != 0
}

/// True when readable by "other" users.
pub fn is_world_readable(meta: &Metadata) -> bool {
    meta.permissions().mode() & 0o004 != 0
}

/// `ls -l` style permission string, e.g. `rwsr-xr-x` (type char omitted).
pub fn mode_string(mode: u32) -> String {
    let bit = |mask: u32, on: char, off: char| {
        if mode & mask != 0 {
            on
        } else {
            off
        }
    };

    let mut s = String::with_capacity(9);
    s.push(bit(0o400, 'r', '-'));
    s.push(bit(0o200, 'w', '-'));
    let user_exec = bit(0o100, 'x', '-');
    s.push(if mode & SUID != 0 {
        if user_exec == 'x' {
            's'
        } else {
            'S'
        }
    } else {
        user_exec
    });
    s.push(bit(0o040, 'r', '-'));
    s.push(bit(0o020, 'w', '-'));
    let group_exec = bit(0o010, 'x', '-');
    s.push(if mode & SGID != 0 {
        if group_exec == 'x' {
            's'
        } else {
            'S'
        }
    } else {
        group_exec
    });
    s.push(bit(0o004, 'r', '-'));
    s.push(bit(0o002, 'w', '-'));
    let other_exec = bit(0o001, 'x', '-');
    s.push(if mode & STICKY != 0 {
        if other_exec == 'x' {
            't'
        } else {
            'T'
        }
    } else {
        other_exec
    });
    s
}

// ---------------------------------------------------------------------------
// POSIX file capabilities (security.capability xattr) — the getcap()-free
// equivalent, read with a single lgetxattr syscall per executable.
// ---------------------------------------------------------------------------

/// Capability bit names, indexed by bit position (linux/capability.h).
pub const CAP_NAMES: &[&str] = &[
    "cap_chown",             // 0
    "cap_dac_override",      // 1
    "cap_dac_read_search",   // 2
    "cap_fowner",            // 3
    "cap_fsetid",            // 4
    "cap_kill",              // 5
    "cap_setgid",            // 6
    "cap_setuid",            // 7
    "cap_setpcap",           // 8
    "cap_linux_immutable",   // 9
    "cap_net_bind_service",  // 10
    "cap_net_broadcast",     // 11
    "cap_net_admin",         // 12
    "cap_net_raw",           // 13
    "cap_ipc_lock",          // 14
    "cap_ipc_owner",         // 15
    "cap_sys_module",        // 16
    "cap_sys_rawio",         // 17
    "cap_sys_chroot",        // 18
    "cap_sys_ptrace",        // 19
    "cap_sys_pacct",         // 20
    "cap_sys_admin",         // 21
    "cap_sys_boot",          // 22
    "cap_sys_nice",          // 23
    "cap_sys_resource",      // 24
    "cap_sys_time",          // 25
    "cap_sys_tty_config",    // 26
    "cap_mknod",             // 27
    "cap_lease",             // 28
    "cap_audit_write",       // 29
    "cap_audit_control",     // 30
    "cap_setfcap",           // 31
    "cap_mac_override",      // 32
    "cap_mac_admin",         // 33
    "cap_syslog",            // 34
    "cap_wake_alarm",        // 35
    "cap_block_suspend",     // 36
    "cap_audit_read",        // 37
    "cap_perfmon",           // 38
    "cap_bpf",               // 39
    "cap_checkpoint_restore", // 40
];

/// Capability bits that are immediately useful for privilege escalation.
pub const DANGEROUS_CAP_BITS: &[u32] = &[
    0,  // chown (can take ownership of /etc/shadow or /etc/passwd)
    1,  // dac_override
    2,  // dac_read_search (shocker)
    3,  // fowner
    6,  // setgid
    7,  // setuid
    16, // sys_module
    17, // sys_rawio
    19, // sys_ptrace
    21, // sys_admin
    25, // sys_time
    27, // mknod
    31, // setfcap (can grant cap_setuid to any binary)
    34, // syslog
    39, // bpf
];

/// Permitted + inheritable capability sets of a file, read from the
/// `security.capability` xattr. `None` when the file carries no capability
/// or the xattr cannot be inspected (never surfaces an error — absence is
/// the overwhelmingly common case).
pub fn file_capabilities(path: &Path) -> Option<(u64, u64)> {
    const XATTR_NAME: &[u8] = b"security.capability\0";
    let bytes = path.as_os_str().as_bytes();
    let mut buf = [0u8; 28];

    let n = if bytes.len() < 512 && !bytes.contains(&0) {
        let mut stack_path = [0u8; 512];
        stack_path[..bytes.len()].copy_from_slice(bytes);
        stack_path[bytes.len()] = 0;
        // SAFETY: both NUL-terminated byte buffers live on the stack across the
        // syscall; `buf` is writable for `buf.len()` bytes.
        unsafe {
            libc::lgetxattr(
                stack_path.as_ptr().cast(),
                XATTR_NAME.as_ptr().cast(),
                buf.as_mut_ptr().cast(),
                buf.len(),
            )
        }
    } else {
        let cpath = CString::new(bytes).ok()?;
        unsafe {
            libc::lgetxattr(
                cpath.as_ptr(),
                XATTR_NAME.as_ptr().cast(),
                buf.as_mut_ptr().cast(),
                buf.len(),
            )
        }
    };
    if n <= 0 {
        return None;
    }
    decode_vfs_caps(&buf, n as usize)
}

/// Decode `security.capability` bytes per the kernel layout
/// (include/uapi/linux/capability.h). Pure so the exact on-disk format is
/// unit-testable without an xattr-capable filesystem.
pub fn decode_vfs_caps(buf: &[u8], n: usize) -> Option<(u64, u64)> {
    if n < 4 || n > buf.len() {
        return None;
    }
    let word = |off: usize| -> u32 {
        if off + 4 > n {
            0
        } else {
            u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
        }
    };
    // Layout (include/uapi/linux/capability.h):
    //   struct vfs_cap_data {
    //       __le32 magic_etc;
    //       struct { __le32 permitted; __le32 inheritable; } data[2];
    //   };
    //   v1 (12 B): data[0].permitted @4, data[0].inheritable @8;
    //   v2 (20 B): permitted = data[0].permitted@4 | data[1].permitted@12 << 32,
    //              inheritable = data[0].inheritable@8 | data[1].inheritable@16 << 32;
    //   v3 (24 B): same as v2 + `rootid` u32 @20 (namespaced caps).
    // Revision constants are 0x0100_0000 .. 0x0300_0000; bit 0 of magic_etc
    // is VFS_CAP_FLAGS_EFFECTIVE and is masked off.
    match (n, word(0) & !1) {
        (12, 0x0100_0000) => Some((word(4) as u64, word(8) as u64)),
        (20, 0x0200_0000) | (24, 0x0300_0000) => Some((
            word(4) as u64 | (word(12) as u64) << 32,
            word(8) as u64 | (word(16) as u64) << 32,
        )),
        _ => None,
    }
}

/// Render a capability set as `cap_net_raw,cap_net_admin`.
pub fn render_caps(caps: u64) -> String {
    let names: Vec<&str> = CAP_NAMES
        .iter()
        .enumerate()
        .filter(|(bit, _)| caps & (1u64 << bit) != 0)
        .map(|(_, name)| *name)
        .collect();
    if names.is_empty() {
        "(none)".to_string()
    } else {
        names.join(",")
    }
}

// ---------------------------------------------------------------------------
// /etc/passwd
// ---------------------------------------------------------------------------

/// One /etc/passwd record (only the fields the checks need).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswdEntry {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub home: String,
    pub shell: String,
}

/// Parse one passwd line; `None` for blanks, comments and malformed rows.
pub fn parse_passwd_line(line: &str) -> Option<PasswdEntry> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let mut fields = line.split(':');
    let name = fields.next()?.to_string();
    let _hash = fields.next()?;
    let uid = fields.next()?.parse().ok()?;
    let gid = fields.next()?.parse().ok()?;
    let _gecos = fields.next()?;
    let home = fields.next()?.to_string();
    let shell = fields.next().unwrap_or("/bin/sh").to_string();
    Some(PasswdEntry {
        name,
        uid,
        gid,
        home,
        shell,
    })
}

/// Read + parse /etc/passwd once; shared by several modules.
pub fn read_passwd_entries() -> Result<Vec<PasswdEntry>, AuditError> {
    let mut entries = Vec::new();
    for_each_line(Path::new("/etc/passwd"), |line| {
        if let Some(entry) = parse_passwd_line(line) {
            entries.push(entry);
        }
    })?;
    Ok(entries)
}

/// True when the passwd shell looks like a real login shell.
pub fn has_login_shell(shell: &str) -> bool {
    !shell.contains("nologin") && !shell.contains("false")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_string_renders_special_bits() {
        assert_eq!(mode_string(0o755), "rwxr-xr-x");
        assert_eq!(mode_string(0o644), "rw-r--r--");
        assert_eq!(mode_string(0o4755), "rwsr-xr-x");
        assert_eq!(mode_string(0o2755), "rwxr-sr-x");
        assert_eq!(mode_string(0o1777), "rwxrwxrwt");
        assert_eq!(mode_string(0o666), "rw-rw-rw-");
        assert_eq!(mode_string(0o4644), "rwSr--r--");
    }

    #[test]
    fn decodes_kernel_vfs_cap_layouts() {
        // Kernel layout (include/uapi/linux/capability.h):
        //   magic_etc u32; v1: permitted, inheritable (u32 each);
        //   v2/v3: permitted/inheritable as lower|upper<<32; v3 adds
        //   rootid u32 at the END. Revisions 0x0100_0000 … 0x0300_0000,
        //   bit 0 = VFS_CAP_FLAGS_EFFECTIVE.
        let le = |v: u32| v.to_le_bytes();

        // v1, effective set: cap_chown(0) + cap_dac_override(1).
        let mut v1 = Vec::new();
        v1.extend_from_slice(&le(0x0100_0000 | 1));
        v1.extend_from_slice(&le(0b11)); // permitted
        v1.extend_from_slice(&le(0b01)); // inheritable
        assert_eq!(decode_vfs_caps(&v1, 12), Some((0b11, 0b01)));

        // v2 with upper words per struct vfs_cap_data { data[0], data[1] }:
        // permitted = 3 | (1 << 39) (CAP_BPF in data[1].permitted),
        // inheritable = (1 << 7) | (1 << 34) (cap_setuid in data[0].inheritable,
        // cap_syslog in data[1].inheritable).
        let mut v2 = Vec::new();
        v2.extend_from_slice(&le(0x0200_0000 | 1));
        v2.extend_from_slice(&le(3));         // data[0].permitted (bits 0..31)
        v2.extend_from_slice(&le(1u32 << 7)); // data[0].inheritable (bits 0..31)
        v2.extend_from_slice(&le(1u32 << 7)); // data[1].permitted (bits 32..63 -> bit 39 = CAP_BPF)
        v2.extend_from_slice(&le(1u32 << 2)); // data[1].inheritable (bits 32..63 -> bit 34 = CAP_SYSLOG)
        assert_eq!(
            decode_vfs_caps(&v2, 20),
            Some((3 | (1u64 << 39), (1u64 << 7) | (1u64 << 34)))
        );

        // Inheritable-only low bit (cap_setuid+i) must NOT bleed into permitted upper bits.
        let mut inh_only = Vec::new();
        inh_only.extend_from_slice(&le(0x0200_0000));
        inh_only.extend_from_slice(&le(0));         // data[0].permitted
        inh_only.extend_from_slice(&le(1u32 << 7)); // data[0].inheritable
        inh_only.extend_from_slice(&le(0));         // data[1].permitted
        inh_only.extend_from_slice(&le(0));         // data[1].inheritable
        assert_eq!(decode_vfs_caps(&inh_only, 20), Some((0, 1u64 << 7)));

        // v3: same data[0..2] layout + rootid as the LAST word (offset 20).
        let mut v3 = Vec::new();
        v3.extend_from_slice(&le(0x0300_0000 | 1));
        v3.extend_from_slice(&le(3));    // data[0].permitted
        v3.extend_from_slice(&le(1));    // data[0].inheritable
        v3.extend_from_slice(&le(0));    // data[1].permitted
        v3.extend_from_slice(&le(0));    // data[1].inheritable
        v3.extend_from_slice(&le(1000)); // rootid (namespace uid)
        assert_eq!(decode_vfs_caps(&v3, 24), Some((3, 1)));

        // v3 without the effective flag still decodes.
        v3[0..4].copy_from_slice(&0x0300_0000u32.to_le_bytes());
        assert_eq!(decode_vfs_caps(&v3, 24), Some((3, 1)));

        // Wrong magic (the pre-fix constants) must NOT decode.
        let mut wrong = Vec::new();
        wrong.extend_from_slice(&le(0x0001_0000));
        wrong.extend_from_slice(&le(1));
        wrong.extend_from_slice(&le(1));
        assert_eq!(decode_vfs_caps(&wrong, 12), None);
        // Truncated buffer is rejected.
        assert_eq!(decode_vfs_caps(&v2[..8], 8), None);
    }

    #[test]
    fn foreign_group_members_include_primary_gids() {
        // Owner is the only supplementary member — not foreign.
        assert!(!group_has_foreign_members_in(
            &["jayy".to_string()],
            &[1001],
            1001,
            Some("jayy")
        ));
        // A different supplementary member IS foreign.
        assert!(group_has_foreign_members_in(
            &["jayy".to_string(), "backup".to_string()],
            &[1001],
            1001,
            Some("jayy")
        ));
        // No supplementary members, but another account's PRIMARY group is
        // this gid — foreign (the pre-fix code missed this case entirely).
        assert!(group_has_foreign_members_in(&[], &[1001, 2002], 1001, Some("jayy")));
        assert!(!group_has_foreign_members_in(&[], &[1001], 1001, Some("jayy")));
        // Unknown owner: any supplementary member counts as foreign.
        assert!(group_has_foreign_members_in(&["backup".to_string()], &[1001], 1001, None));
    }

    #[test]
    fn auditor_write_checks_ignore_root() {
        // As root every file is owner-writable in DAC terms — the check is
        // meaningless and must not flood the report.
        assert!(!auditor_owner_writable(0o600, 0, 0));
        assert!(auditor_owner_writable(0o600, 1001, 1001));
        assert!(!auditor_owner_writable(0o600, 1001, 1002));
        assert!(!auditor_owner_writable(0o400, 1001, 1001));
        assert!(!auditor_group_writable(0o660, 1001, &[1001], 0));
        assert!(auditor_group_writable(0o660, 1001, &[1001], 1001));
        assert!(!auditor_group_writable(0o660, 1002, &[1001], 1001));
    }

    /// v1.0.2: one invalid UTF-8 byte must not abort the scan — lines
    /// after it are still visited (lossily decoded). `BufRead::lines()`
    /// used to stop at the first `Err(InvalidData)`.
    #[test]
    fn for_each_line_survives_non_utf8_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("history");
        std::fs::write(&path, b"export TOKEN=abc\nbad\xff\xfebyte\nexport PASS=xyz\n").unwrap();
        let mut lines = Vec::new();
        for_each_line(&path, |line| lines.push(line.to_string())).unwrap();
        assert_eq!(lines.len(), 3, "all lines visited despite invalid UTF-8: {lines:?}");
        assert!(lines[2].contains("PASS=xyz"), "{lines:?}");
    }

    #[test]
    fn for_each_line_reports_read_errors_after_open() {
        let dir = tempfile::tempdir().unwrap();
        let mut lines = 0;
        let result = for_each_line(dir.path(), |_| lines += 1);
        assert!(matches!(result, Err(AuditError::Io { .. })));
        assert_eq!(lines, 0);
    }

    #[test]
    fn dpkg_info_lists_map_paths_to_packages() {
        let dir = tempfile::tempdir().unwrap();
        let info = dir.path();
        std::fs::write(info.join("sudo.list"), "/usr/bin/sudo\n/usr/bin/sudoedit\n").unwrap();
        std::fs::write(
            info.join("kwin-wayland:amd64.list"),
            "/usr/bin/kwin_wayland\n",
        )
        .unwrap();
        // Other files (md5sums, conffiles) must be ignored.
        std::fs::write(info.join("sudo.md5sums"), "junk\n").unwrap();

        let db = dpkg_file_owners_from(info);
        assert_eq!(db.get("/usr/bin/sudo").map(String::as_str), Some("sudo"));
        assert_eq!(db.get("/usr/bin/sudoedit").map(String::as_str), Some("sudo"));
        // Arch qualifier stripped from the package name.
        assert_eq!(
            db.get("/usr/bin/kwin_wayland").map(String::as_str),
            Some("kwin-wayland")
        );
        assert!(db.len() == 3);
        // Missing dir → empty map (rpm/apk hosts).
        assert!(dpkg_file_owners_from(&dir.path().join("missing")).is_empty());
    }

    #[test]
    fn classification_maps_io_error_kinds() {
        let denied = AuditError::from_io(
            "/etc/shadow",
            std::io::Error::from(std::io::ErrorKind::PermissionDenied),
        );
        assert!(matches!(
            denied.skip_reason(),
            crate::core::types::SkipReason::PrivilegeDenied { .. }
        ));

        let missing = AuditError::from_io(
            "/etc/does-not-exist",
            std::io::Error::from(std::io::ErrorKind::NotFound),
        );
        assert!(matches!(
            missing.skip_reason(),
            crate::core::types::SkipReason::NotApplicable { .. }
        ));
    }

    #[test]
    fn parses_passwd_fixture_lines() {
        let entry = parse_passwd_line("root:x:0:0:root:/root:/bin/bash").expect("valid line");
        assert_eq!(entry.uid, 0);
        assert_eq!(entry.home, "/root");
        assert!(parse_passwd_line("# comment").is_none());
        assert!(parse_passwd_line("").is_none());
        assert!(parse_passwd_line("svc:x:not-a-number:0::/:").is_none());
    }

    #[test]
    fn cap_render_lists_bits() {
        let set = (1u64 << 13) | (1u64 << 10); // net_raw + net_bind_service
        assert_eq!(render_caps(set), "cap_net_bind_service,cap_net_raw");
        assert_eq!(render_caps(0), "(none)");
    }

    #[test]
    fn file_capabilities_absent_for_plain_files() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("plain");
        std::fs::write(&file, b"x").unwrap();
        assert!(file_capabilities(&file).is_none());
    }
}
