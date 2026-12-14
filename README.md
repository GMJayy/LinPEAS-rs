# LinPEAS-rs

[![Release](https://img.shields.io/github/v/release/GMJayy/LinPEAS-rs?style=flat-square)](https://github.com/GMJayy/LinPEAS-rs/releases)
[![CI](https://img.shields.io/github/actions/workflow/status/GMJayy/LinPEAS-rs/ci.yml?branch=main&style=flat-square)](https://github.com/GMJayy/LinPEAS-rs/actions/workflows/ci.yml)
![Rust](https://img.shields.io/badge/rust-1.85%2B-orange?style=flat-square)
![Platform](https://img.shields.io/badge/platform-linux%20amd64-blue?style=flat-square)
![Tests](https://img.shields.io/badge/tests-146-brightgreen?style=flat-square)
![Checks](https://img.shields.io/badge/checks-80-informational?style=flat-square)
![License](https://img.shields.io/badge/license-MIT-green?style=flat-square)

Tool audit keamanan dan privilege escalation Linux dalam satu binary Rust.
Terinspirasi dari `linpeas.sh`, ditulis ulang tanpa shell scripting dengan fokus
pada presisi data, noise minimal, dan eksekusi cepat.

Output tersedia dalam teks berwarna untuk terminal serta JSON dengan urutan
deterministik untuk perbandingan baseline.

## Penggunaan Cepat

Unduh binary dari [GitHub Releases](https://github.com/GMJayy/LinPEAS-rs/releases)
(pilih `glibc` untuk distro Linux umum, atau `musl` jika butuh binary statis),
beri izin eksekusi, lalu jalankan:

```sh
chmod +x linpeas-rs-linux-amd64-glibc
./linpeas-rs-linux-amd64-glibc
```

Opsi CLI yang tersedia:

```sh
./linpeas-rs                      # audit penuh, output teks berwarna
./linpeas-rs --json > out.json    # laporan JSON deterministik ke stdout
./linpeas-rs --only files,users   # jalankan modul tertentu saja
./linpeas-rs --profile            # tampilkan durasi per modul di stderr
./linpeas-rs --exit-code          # kembalikan exit code 0-4 sesuai severity tertinggi
./linpeas-rs --color              # paksa warna ANSI meski stdout bukan TTY
./linpeas-rs --no-color           # matikan warna ANSI (juga menghormati NO_COLOR)
```

Secara default, scan yang selesai normal keluar dengan `0`. Jika `--exit-code` diberikan, exit code mengikuti severity tertinggi:

| Exit Code | Severity |
| --------- | -------- |
| `0` | Info / bersih |
| `1` | Low |
| `2` | Medium |
| `3` | High |
| `4` | Critical |

## Prinsip Desain

- **Read-only**: hanya membaca `/proc`, `/sys`, `/etc`, dan filesystem; tidak menulis atau memodifikasi target.
- **Zero-network**: tidak ada port scan, ping, atau probe metadata cloud.
- **Zero-fork**: seluruh jalur audit menggunakan syscall dan pembacaan file langsung, dengan satu pengecualian terdokumentasi (`sudo -n -l` non-interaktif).
- **Bukti cakupan**: setiap klaim negatif menyertakan jumlah cakupan (`checked N executables`, `N files scanned`).
- **Output raw untuk shell history**: temuan kredensial di history ditampilkan apa adanya untuk kebutuhan CTF dan pentest, dilengkapi deduplikasi `(N occurrences)`, pemotongan cerdas (`>1000` karakter tanpa memotong kredensial), dan penurunan severity ke `Info` untuk referensi variabel. Periksa output sebelum membagikannya ke publik.

## Modul Audit (10 Modul, 80 Check)

| Modul | Cakupan Utama |
| ----- | ------------- |
| `files` | SUID/SGID + GTFOBins, file capabilities, file/direktori world-writable, `fstab`, `/etc` writable, `ld.so.preload`, unit systemd & udev, backup, mount aktif |
| `users` | Akun UID 0, `/etc/shadow`, `sudoers`, `sudo -n -l` + GTFOBins, grup istimewa, `doas`, anomali PAM, autologin SDDM, NSS, kunci `.ssh` & `authorized_keys` |
| `processes` | Cron & systemd timer, proses EDR/AV, `cwd` proses UID 0, binary terhapus yang masih berjalan, argumen `cmdline` |
| `system` | `os-release`, kernel & uptime, hint CVE `sudo` dengan konteks changelog distro, higiene `PATH`, environment variables, ASLR & `kptr_restrict` |
| `network` | Listener TCP/UDP dari `/proc`, interface, `hosts` & `resolv.conf`, `sshd_config`, export NFS, VPN, SNMP, Samba |
| `software` | Jumlah paket terpasang, utilitas audit/build di `PATH`, snap/flatpak, direktori paket lokal |
| `secrets` | File kredensial home, shell history (raw output, deduplikasi, klasifikasi leak vs local read), config `/etc` & web root, auth registry Docker, PSK Wi-Fi |
| `containers` | Konteks runtime, socket container, grup `docker`/`lxd`, `daemon.json`, service account Kubernetes, `CapEff`, guest LXC |
| `cloud` | File kredensial AWS/GCP/Azure/K8s, environment cloud, `cloud-init`, `kubeconfig` |
| `defenses` | SELinux/AppArmor, sysctl hardening, boot flags, mitigasi CPU, polkit, firewall, `auditd` |

## Batasan

- Deteksi CVE terbatas pada hint versi paket lokal. Penyebutan CVE di changelog ditampilkan sebagai konteks dengan status perbaikan yang belum terverifikasi.
- Tidak melakukan eksploitasi, fuzzing, atau eksekusi payload.
- Hanya mendukung Linux (x86_64 glibc dan musl).

## Database GTFOBins

Repository menyertakan stub kosong (`src/core/gtfobins_generated.rs`) beserta
tabel hint dasar agar build tetap bekerja secara offline. Untuk mengisi database
GTFOBins lengkap dari upstream sebelum build, jalankan:

```sh
./scripts/update-gtfobins.sh
cargo build --release
```

Membutuhkan `git`, `python3`, dan `pyyaml`.

## Build dari Source

Membutuhkan Rust stable `1.85` atau lebih baru:

```sh
# Default (glibc)
cargo build --release --locked

# Opsional: static build (musl, untuk lingkungan tanpa glibc / lintas distro)
rustup target add x86_64-unknown-linux-musl
cargo build --release --locked --target x86_64-unknown-linux-musl
```

Profil rilis menggunakan `opt-level = 3`, fat LTO, `codegen-units = 1`, `strip = true`,
dan `panic = "abort"`. Detail target dan kompatibilitas ada di [BUILD.md](BUILD.md).

## Rilis & CI

Setiap tag `v*` menjalankan GitHub Actions untuk tes, build, dan publikasi ke
GitHub Releases dengan artefak:

- `linpeas-rs-linux-amd64-glibc` — build standar untuk mayoritas distro Linux (`libc.so.6`, `libgcc_s.so.1`).
- `linpeas-rs-linux-amd64-musl` — build statis opsional tanpa dependensi runtime.
- `SHA256SUMS` — checksum kedua binary.

## Lisensi

Dirilis di bawah lisensi MIT. Lihat [LICENSE](LICENSE).
