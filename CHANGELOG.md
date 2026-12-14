# Changelog

All notable changes to LinPEAS-rs are documented here. Format follows
[keep-a-changelog](https://keepachangelog.com/); versions are semver.
Starting with 1.0.0, MAJOR.MINOR.PATCH: MINOR bumps add checks or change
severity calibration, PATCH bumps fix precision without changing claims.

## [1.2.1] - 2026-12-14

### Fixed

- Preserve package-version CVE hints when a local changelog mentions a CVE without verifying the fix.
- Report incomplete TCP and UDP socket-table reads while keeping any findings already collected.
- Return errors encountered while reading files line by line.
- Declare Rust 1.85 as the minimum supported compiler for the locked dependencies.

## [1.2.0] - 2026-12-14

### Added
- GTFOBins database infrastructure with `scripts/update-gtfobins.sh` to generate `src/core/gtfobins_generated.rs` from upstream data.
- SUID binaries not in distro whitelist now lookup GTFOBins database and report `[Critical]` when a known technique exists.
- Sudo NOPASSWD grants now lookup GTFOBins and report `[Critical]`.
- File capabilities with dangerous bits now lookup GTFOBins.
- Repository ships with empty stub database; users run `./scripts/update-gtfobins.sh` to populate from upstream (requires `python3` + `pyyaml`).

## [1.1.1] - 2026-12-14

### Fixed
- Smart truncation in `modules::secrets::truncate_history_line`: when a >1000-char shell history line contains a detected credential, extends the cut point so the full credential value plus 50 characters of trailing context remain visible before `[truncated, N chars total]`; non-credential lines >1000 chars still truncate at 1000 chars.
- Diagnostic key-listing commands (`gpg --list-*`, `ssh-add -l`, `keyctl show`, `openssl list`) are excluded from `CredentialLeak` in `core::sensitive_keys::is_diagnostic_command` and classified as `HistoryLineKind::LocalRead`.
- Variable-reference credential values (`a.pw`, `self.password`, `$PASSWORD`, `${TOKEN}`, `$pw`) are downgraded from `Medium` to `Info` with `(variable reference, not literal value)` annotation, while literal values (`attackerpass1`, `ADMIN123`, API tokens) remain `Medium`.

## [1.1.0] - 2026-12-14

### Changed (BREAKING)
- Credential masking removed entirely. Shell history findings now show raw values. Rationale: primary use case is CTF and penetration testing, where raw credentials are required for immediate copy-paste. `linpeas.sh` reference also shows raw output.
- Truncation at 1000 chars for very long history lines with `[truncated, N chars total]` annotation.
- Credential detection, classification, and severity calibration unchanged.

### Removed
- `src/core/redaction.rs` and all masking functions.
- Masking-related test files (`tests/redaction_unit.rs`, `tests/redaction_integration.rs`).

## [1.0.6] - 2026-12-14

### Fixed
- `/etc/apparmor.d/*` (and `/etc/selinux/`, `/usr/share/doc/`, `/usr/share/man/`, `/usr/lib/`, `/usr/share/applications/`) excluded from credential file detection (`is_excluded_from_credential_detection`) so AppArmor profiles such as `1password` are no longer falsely flagged as `[Medium]` credential files.
- Shell history detector no longer flags `max_tokens`, `tokenizer`, `num_tokens`, etc. as credentials; redaction (`core::redaction`) and detection (`modules::secrets`) now share `core::sensitive_keys::is_credential_key()` as single source of truth.
- Shell history: local read operations (`cat`, `head`, `tail`, `less`, `more`, `grep`, `rg` on non-sensitive files such as `/etc/passwd`) are classified as `LocalRead` and suppressed from `[Medium]` findings while sensitive targets (`/etc/shadow`, `~/.ssh/id_*`, `~/.aws/credentials`, etc.) remain flagged.
- Shell history: identical findings are deduplicated with `(N occurrences)` count.

### Performance
- Eliminated ~138k heap `CString` allocations during file-capabilities scanning by using a stack buffer in `utils::file_capabilities`.
- Reduced mutex/condvar contention in `walk_parallel` via per-worker local directory continuation and overlapped secondary `WalkDir` checks (`check_writable_service_files`, `check_backup_files`, `check_interesting_files`, `check_recent_etc`) via `std::thread::scope`.
- Reused `cve::dpkg_versions()` (`OnceLock`) in `software::check_packages` so `/var/lib/dpkg/status` is parsed once.
- Added `--profile` CLI flag for per-module timing diagnostics.

## [1.0.1] - 2026-12-13

### Fixed
- `core/utils.rs` (`decode_vfs_caps`): fixed Linux kernel `struct vfs_cap_data`
  v2/v3 word layout (`data[0].permitted`, `data[0].inheritable`,
  `data[1].permitted`, `data[1].inheritable`) so high capabilities (bit >= 32
  such as `CAP_SYSLOG` and `CAP_BPF`) are decoded accurately without
  cross-contaminating `inheritable` bits
- `modules/containers.rs`: unified container detection across
  `check_runtime_context` and `check_privileged_capabilities` so host
  overlayfs mounts no longer produce contradictory reports
- `modules/defenses.rs`: added `/sys/module/apparmor` fallback when
  `/sys/kernel/security/apparmor` is unavailable to unprivileged users
- `modules/files.rs`: hardened `walk_parallel` against poisoned mutexes and
  worker thread panics, and woke waiting workers when multiple directories are
  enqueued
- `main.rs`: excluded `[SKIP]` checks from summary severity totals and
  implemented severity-mapped process exit codes (0 Info/clean through 4
  Critical) matching the documented contract
- `README.md`: aligned CLI usage examples (`--json > out.json`, removed
  non-existent `--verbose`) and CVE scope notes with actual binary behavior

### Added
- `core/gtfobins.rs`: added high-signal package manager and admin GTFOBins
  (`apt`, `apt-get`, `dpkg`, `rpm`, `yum`, `dnf`, `git`, `systemctl`,
  `journalctl`, `nano`, `rsync`, `socat`, `openssl`, `pip`, `pip3`, `mysql`,
  `psql`, `sqlite3`, `chroot`, `capsh`, `unshare`)

## [1.0.0] - 2026-12-13

First stable release. All P0/P1/P2 precision blockers from four triage
rounds are closed; the redaction engine, severity calibration and coverage
claims are under contract tests.

### Added
- Integration test suite for redaction (`tests/redaction_integration.rs`,
  `tests/redaction_unit.rs`, `tests/ppp_secrets.rs`) with fixture-driven
  contracts: every redaction change must keep them green; the end-to-end
  test drives the CLI's own history scanner over a fixture home
- Library facade (`src/lib.rs`) so integration tests drive the exact same
  code paths as the CLI binary
- File-capabilities coverage count in the section header
  (`N binaries with capabilities, M benign whitelisted (checked E executables)`)
- Named whitelist entries for benign network tools
  (`/usr/bin/ping, ... benign caps (whitelisted)`) instead of a bare count
- PPP/credential-file size evidence and severity escalation: unreadable
  non-empty files surface as `present, N bytes, non-empty (unreadable,
  contents unverified)` at [Medium]; empty becomes Info; comment-only
  becomes Info
- `authorized_keys` three-state coverage line
  (`N candidate paths checked (names), M exist, K readable, J key(s) found`)
  plus per-path `present but not readable` evidence
- SDDM autologin evidence with explicit config path (4-state:
  enabled / section-only / none / UNVERIFIED)
- `scripts/verify-1.0.0.sh`: the manual pre-tag checklist as a runnable
  script; `SHA256SUMS` for release artifacts
- MIT license (`LICENSE`)

### Changed
- Redaction trims trailing punctuation from credential values, so the
  reported length matches the actual secret (`PASSWORD : «8 chars masked»`
  instead of `«89 chars masked»`); leading quote/bracket decorations are
  trimmed the same way
- Redaction keeps low-entropy flag-like values visible with an explicit
  annotation (`no-bannner` becomes `low-entropy value, possibly not a secret`)
  instead of masking them
- `PAM configuration anomalies` summarized to 3 lines max (scaffolding
  counted once; real anomalies stay per-line)
- Wildcard TCP listeners are [Medium] regardless of port familiarity.
  Severity is never lowered on an unverified premise; firewall presence is
  detected zero-fork and only shapes the annotation
- Release profile uses `opt-level = 3` with fat LTO, one codegen unit,
  `strip`, and `panic = "abort"` (standard optimized build)
- Distribution ships a glibc binary and a static musl binary. UPX packing
  is removed
- Runtime <2s for 71 checks on the reference host (desktop 3.3s; the
  absolute number follows host stat() latency, CPU total about 0.6s)

### Fixed
- Over-mask of `PASSWORD : value` trailing punctuation (89 to 8 chars)
- `authorized_keys` ambiguous "0 path(s)" message: candidates, existence
  and readability are now three distinct counted claims
- `?token=...` query params glued inside a URL now match via the last path
  segment of the key
- SDDM check skipped correctly on hosts without any SDDM config
- File capabilities: `(none)` entries and inheritable-only sets no longer
  listed; `setcap -r` residue filtered

### Removed
- Kernel CVE hint table (replaced by raw version facts plus a disclaimer;
  distro kernels never match upstream ranges, see README "Scope & Limitations")

## [0.2.4] - 2026-12-13

### Added
- `core/redaction.rs`: targeted masking engine with a 24-case corpus:
  word-boundary credential keys, safe-key overrides (`Host`, `action`,
  `max_tokens`), Bearer-skip, query params, URI userinfo
- `SDDM autologin configuration` check (4-state, file-path evidence)
- Guard test: emitted results must equal the declared check count

### Changed
- PAM scaffolding printed once per run, not once per occurrence
- kdeconnect/wildcard listeners restored to [Medium] (option b)

### Fixed
- `PASSWORD : ADMIN123` leak (standalone separator tokens)
- Over-masking of `Host:`, `Content-Type:`, `action=`, `max_tokens:`

## [0.2.3] - 2026-12-13

### Added
- Parallel directory walk (stat-latency bound; audit ~4.3s on the sandbox
  VM, CPU about 0.6s)
- Distro changelog backport detection for CVE hints (flate2, zero network)

### Changed
- `nullok` reported as `unverifiable` with the verification command when
  /etc/shadow is unreadable
- Kernel version CVE hints dropped (distro kernels never match upstream)

### Fixed
- `/etc/resolv.conf` no longer flagged 0777 (stat the target, not the
  symlink)

## [0.2.2] - 2026-12-12

### Fixed
- SUID `chrome-sandbox` and other distro-standard helpers whitelisted
- File capabilities: `setcap -r` residue filtered, distro-package
  attribution with negative risk
- `sudo -l` GTFOBins wildcard analysis; ALL-with-password is not passwordless

## [0.2.1] - 2026-12-12

### Fixed
- First post-audit precision pass: scoring noise (High/Medium) reduced,
  reachability gates for SUID/caps/world-writable findings

## [0.2.0] - 2026-12-12

### Added
- Initial modular rewrite of linpeas.sh: 10 modules, zero-fork contract,
  JSON output, static musl artifact
