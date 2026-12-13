//! Bakes the git short hash into the binary (`LINPEAS_GIT`) so every
//! report can attribute its behavior to the exact source revision.

use std::process::Command;

fn main() {
    let hash = Command::new("git")
        .args(["rev-parse", "--short=12", "HEAD"])
        .output()
        .ok()
        .filter(|out| out.status.success())
        .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_string())
        .filter(|hash| !hash.is_empty())
        .unwrap_or_else(|| "unknown".to_string());
    println!("cargo:rustc-env=LINPEAS_GIT={hash}");
    println!("cargo:rerun-if-changed=build.rs");
}
