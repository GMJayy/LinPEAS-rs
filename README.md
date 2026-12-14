# LinPEAS-rs

[![Release](https://img.shields.io/github/v/release/GMJayy/LinPEAS-rs?style=flat-square)](https://github.com/GMJayy/LinPEAS-rs/releases)
[![CI](https://github.com/GMJayy/LinPEAS-rs/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/GMJayy/LinPEAS-rs/actions/workflows/ci.yml)
![Rust](https://img.shields.io/badge/rust-1.74%2B-orange?style=flat-square)
![Platform](https://img.shields.io/badge/platform-linux%20amd64-blue?style=flat-square)
![Tests](https://img.shields.io/badge/tests-137-brightgreen?style=flat-square)
![Checks](https://img.shields.io/badge/checks-79-informational?style=flat-square)
![License](https://img.shields.io/badge/license-MIT-green?style=flat-square)

Audit privilege escalation dan keamanan Linux dalam satu binary Rust. Proyek ini
mengambil ide linpeas.sh, lalu menulis ulang jalur audit tanpa shell. Alat tidak
membuka koneksi jaringan, tidak menulis ke sistem yang diperiksa, dan tidak
mencetak nilai secret.

Output tersedia sebagai teks berwarna untuk terminal dan JSON dengan urutan
stabil untuk diff baseline.

## Prinsip dasar

- **Zero network**: tidak ada ping, port scan, atau probe metadata cloud.
- **Read-only**: semua data dibaca dari `/proc`, `/sys`, `/etc`, dan filesystem.
- **Zero-fork**: jalur audit tidak mengeksekusi program lain. Satu pengecualian
  terdokumentasi: `sudo -n -l` non-interaktif.
- **Nilai secret tidak dicetak**: deteksi kandidat tetap ada, nilai diganti
  penanda `«N chars masked»`.
- **Output**: teks berwarna dan `--json` dengan urutan stabil.

## Cakupan dan batasan

- LinPEAS-rs adalah pemindai konfigurasi. Alat melaporkan kondisi filesystem,
  proses, jaringan, dan akun sebagai fakta. Alat tidak memberi vonis CVE kernel
  atau paket. Untuk CVE, gunakan linux-exploit-suggester, security tracker
  distro, atau scanner khusus.
- Deteksi terkait CVE terbatas pada hint versi lokal dengan pengecekan
  backport dari changelog distro (seperti `sudo` dan paket kritis tertentu
  seperti `libc6`). Hasilnya berupa fakta versi, bukan klaim eksploitabilitas.
- Redaksi bersifat best-effort. Periksa file history secara manual sebelum
  membagikan output.
- Klaim negatif selalu disertai bukti cakupan (`checked N executables`,
  `N config file(s) scanned`). "0 ditemukan" berarti tidak ada temuan dalam
  cakupan yang dinyatakan, bukan berarti tidak ada apa pun di sistem.

## Modul

1. **files**: SUID/SGID dan GTFOBins, file capabilities, executable dan
   direktori world-writable, fstab, file keamanan `/etc` yang writable,
   `ld.so.preload`, unit systemd dan rule udev, artefak backup, nama file
   berbau kredensial dengan bukti ukuran, perubahan `/etc` terbaru, mount
   aktif.
2. **users**: akun UID 0, shadow termasuk password kosong, sudoers,
   `sudo -l` tanpa password, grup istimewa, doas, anomali PAM (diringkas
   maksimal 3 baris), autologin SDDM (4 status), NSS, kunci `.ssh`,
   `authorized_keys` (3 status).
3. **processes**: cron dan timer, EDR/AV, cwd proses UID 0, binary yang sudah
   dihapus, argumen cmdline berbau kredensial (nilai tidak dicetak).
4. **system**: os-release, kernel dan uptime, deteksi backport CVE sudo dari
   changelog distro, higiene PATH, secret di environment, ASLR/kptr.
5. **network**: listener TCP wildcard, loopback, dan alamat spesifik, UDP
   wildcard, interface, hosts dan resolv.conf, `sshd_config`, export NFS,
   VPN, SNMP, samba.
6. **software**: jumlah paket, alat privesc di PATH, snap/flatpak, direktori
   paket lokal pengguna.
7. **secrets**: file kredensial, history shell dengan redaksi tertarget,
   config `/etc` dan web root, auth registry docker, PSK wifi.
8. **containers**: konteks runtime, socket runtime, grup docker/lxd,
   `daemon.json`, service account k8s, CapEff, guest LXC.
9. **cloud**: file kredensial AWS/GCP/Azure/K8s, environment variable,
   cloud-init, kubeconfig admin.
10. **defenses**: SELinux/AppArmor, sysctl hardening, flag boot, matriks
    kerentanan CPU, polkit, firewall, auditd.

## Yang tidak diperiksa

- Vonis CVE/exploit untuk kernel atau paket. Pengecualiannya hanya deteksi
  backport sudo dari changelog distro.
- Pemindaian jaringan. Listener dibaca dari `/proc`, bukan hasil port scan.
- Fuzzing atau eksekusi payload. Alat tidak menulis, tidak menjalankan
  payload, dan tidak melakukan eskalasi.
- Windows dan macOS.
- Probe metadata cloud.


### GTFOBins Database

Repository ships with an empty stub (`src/core/gtfobins_generated.rs`) so builds work offline. Run `./scripts/update-gtfobins.sh` to populate the database from upstream (requires `git`, `python3`, and `pyyaml`).

## Build

Butuh Rust stable 1.74 atau lebih baru.

```sh
# Dinamis (glibc)
cargo build --release --locked
# target/release/linpeas-rs

# Statis (musl, tanpa dependensi runtime)
rustup target add x86_64-unknown-linux-musl
cargo build --release --locked --target x86_64-unknown-linux-musl
# target/x86_64-unknown-linux-musl/release/linpeas-rs
```

Profil rilis memakai `opt-level = 3`, fat LTO, satu codegen unit, `strip`, dan
`panic = "abort"`. Detail target dan kompatibilitas ada di [BUILD.md](BUILD.md).

## Distribusi

Setiap tag `v*` menjalankan workflow yang menguji, membangun dua artefak, dan
mengunggahnya ke GitHub Releases:

- `linpeas-rs-linux-amd64-musl`: statis, tanpa dependensi.
- `linpeas-rs-linux-amd64-glibc`: dinamis, butuh `libc.so.6` dan
  `libgcc_s.so.1`.
- `SHA256SUMS`: checksum kedua artefak.

GitHub tidak menyimpan permission file pada aset rilis, jadi beri izin eksekusi
setelah mengunduh:

```sh
chmod +x linpeas-rs-linux-amd64-musl
./linpeas-rs-linux-amd64-musl
```

Workflow CI berjalan pada push ke `main` dan pull request untuk menjalankan test
dan build.

## Penggunaan

```sh
./linpeas-rs                     # audit penuh, output teks berwarna
./linpeas-rs --json > out.json   # tulis laporan JSON ke file via redirect stdout
./linpeas-rs --only files,users  # jalankan modul tertentu saja
./linpeas-rs --no-color          # matikan warna ANSI
```

Exit code mengikuti severity tertinggi: 0 bersih sampai 4 Critical.

## Lisensi

Dirilis di bawah lisensi MIT. Lihat [LICENSE](LICENSE).

