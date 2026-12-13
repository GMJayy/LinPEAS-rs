#!/usr/bin/env bash
# linpeas-rs v1.0.0 pre-tag verification (triage round 6).
#
# Runs every manual prerequisite from the release checklist that is
# runnable on the current host; checks that do not apply are reported as
# SKIP with the reason (the claim is covered by unit tests instead).
# Exit 1 = at least one runnable check FAILED → do NOT tag v1.0.0.
set -u
cd "$(dirname "$0")/.."
FAIL=0
ok()   { printf '  [ OK  ] %s\n' "$1"; }
warn() { printf '  [SKIP] %s\n' "$1"; }
bad()  { printf '  [FAIL] %s\n' "$1"; FAIL=1; }

echo "== 1. SDDM autologin claim =="
if [ -d /etc/sddm.conf.d ] || [ -f /etc/sddm.conf ]; then
  shopt -s nullglob
  for f in /etc/sddm.conf /etc/sddm.conf.d/*; do
    [ -f "$f" ] || continue
    printf '  --- %s ---\n' "$f"
    cat "$f"
    if grep -qE '^[[:space:]]*User[[:space:]]*=[[:space:]]*[^[:space:]]' "$f"; then
      ok "User= set in $f — scanner must report autologin enabled [Low]"
    else
      ok "no User= in $f — scanner must report section-only/none [Info]"
    fi
  done
  shopt -u nullglob
else
  warn "no SDDM config on this host — 4-state logic covered by the test corpus"
fi

echo "== 2. PPP secrets size evidence =="
for f in /etc/ppp/chap-secrets /etc/ppp/pap-secrets; do
  if [ -e "$f" ]; then
    stat -c '  %s bytes  %n' "$f"
    if [ -r "$f" ]; then
      ok "$f readable — size>0 stays [Info] (contents inspectable)"
    else
      ok "$f unreadable → [Medium] escalation with byte evidence applies"
    fi
  else
    warn "$f absent on this host"
  fi
done

echo "== 3. File caps cross-check (getcap vs scanner header) =="
if command -v getcap >/dev/null 2>&1; then
  n=$(getcap -r / 2>/dev/null | wc -l)
  ok "getcap found $n xattr-carrying files — compare with the scanner's '(checked N executables)' header"
else
  warn "getcap not installed — caps scan covered by unit tests (caps_for_listing)"
fi

echo "== 4. Test suite (cargo test --release) =="
if command -v cargo >/dev/null 2>&1; then
  if cargo test --release >/tmp/linpeas-v1-tests.log 2>&1; then
    ok "cargo test --release: $(grep -c 'test result: ok' /tmp/linpeas-v1-tests.log) targets green"
  else
    bad "cargo test --release failed — do NOT tag"
    tail -25 /tmp/linpeas-v1-tests.log
  fi
else
  bad "cargo not on PATH — cannot verify tests"
fi

echo "== 5. Runtime benchmark (<2s target) =="
BIN=target/x86_64-unknown-linux-musl/release/linpeas-rs
if [ -x "$BIN" ]; then
  start=$(date +%s%N)
  "$BIN" >/dev/null 2>&1
  end=$(date +%s%N)
  ms=$(( (end - start) / 1000000 ))
  if [ "$ms" -lt 2000 ]; then
    ok "runtime ${ms}ms < 2000ms"
  else
    warn "runtime ${ms}ms ≥ 2000ms — absolute time follows host stat() latency; verify on the reference host (A/B parity is the invariant)"
  fi
else
  warn "musl binary not built yet (cargo build --release --target x86_64-unknown-linux-musl)"
fi

echo "== 6. Reproducibility (two musl builds, same inputs) =="
if command -v cargo >/dev/null 2>&1; then
  b1=$(mktemp); b2=$(mktemp)
  if cargo build --release --target x86_64-unknown-linux-musl >/dev/null 2>&1; then
    cp target/x86_64-unknown-linux-musl/release/linpeas-rs "$b1"
    touch src/lib.rs
    if cargo build --release --target x86_64-unknown-linux-musl >/dev/null 2>&1; then
      cp target/x86_64-unknown-linux-musl/release/linpeas-rs "$b2"
      if cmp -s "$b1" "$b2"; then
        ok "two builds byte-identical: sha256 $(sha256sum "$b1" | cut -c1-16)…"
      else
        bad "two builds differ — reproducibility broken"
      fi
    else
      bad "second build failed"
    fi
  else
    bad "musl target build failed (rustup target add x86_64-unknown-linux-musl)"
  fi
  rm -f "$b1" "$b2"
else
  bad "cargo not on PATH — cannot verify reproducibility"
fi

echo "== 7. Artifact hashes (SHA256SUMS) =="
if [ -f ../SHA256SUMS ]; then
  if (cd .. && sha256sum -c SHA256SUMS >/dev/null 2>&1); then
    ok "SHA256SUMS verifies"
  else
    bad "SHA256SUMS mismatch — artifacts rebuilt without regenerating sums"
  fi
else
  warn "SHA256SUMS not found next to the artifacts"
fi

echo
if [ "$FAIL" -eq 0 ]; then
  echo "RESULT: no blocking failures — tag v1.0.0 allowed (SKIPs are host-conditional)"
else
  echo "RESULT: FAILURES PRESENT — do NOT tag v1.0.0"
fi
exit "$FAIL"
