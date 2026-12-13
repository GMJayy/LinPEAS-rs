# Build LinPEAS-rs

Target: Linux amd64. Repo menghasilkan dua artefak distribusi, satu dinamis
(glibc) dan satu statis (musl).

## Build standar (glibc)

```sh
cargo build --release --locked
# binary: target/release/linpeas-rs
```

Profil rilis: `opt-level = 3`, `lto = "fat"`, `codegen-units = 1`,
`strip = true`, `panic = "abort"`.

## Build statis (musl)

Binary `static-pie` tanpa dependensi runtime. Cocok untuk container, distro
minimal, dan host tanpa glibc.

```sh
rustup target add x86_64-unknown-linux-musl
cargo build --release --locked --target x86_64-unknown-linux-musl
# binary: target/x86_64-unknown-linux-musl/release/linpeas-rs
```

## Dependensi runtime

- glibc: `libc.so.6` dan `libgcc_s.so.1`.
- musl: tidak ada, binary statis.

Tidak ada OpenSSL, plugin dinamis, atau subprocess di jalur audit. Satu-satunya
fork yang diizinkan adalah query non-interaktif `sudo -n -l`.

## Rilis

Workflow `.github/workflows/release.yml` berjalan saat tag `v*` didorong. Workflow
menjalankan test, membangun kedua target di container Debian bullseye (glibc 2.31)
agar binary glibc tetap kompatibel dengan distro yang lebih lama, lalu mengunggah
`linpeas-rs-linux-amd64-glibc`, `linpeas-rs-linux-amd64-musl`, dan `SHA256SUMS` ke
GitHub Releases.
