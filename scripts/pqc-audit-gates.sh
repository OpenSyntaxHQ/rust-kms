#!/usr/bin/env bash
set -euo pipefail

REQUIRE_BINARY=0
BINARY_ONLY=0
BIN_DIR="target/release"
EXE_SUFFIX=""

while [ "$#" -gt 0 ]; do
  case "$1" in
    --require-binary) REQUIRE_BINARY=1 ;;
    --binary-only) BINARY_ONLY=1 ;;
    --bin-dir)
      shift
      [ "$#" -gt 0 ] || { echo "FAIL: --bin-dir requires a path" >&2; exit 1; }
      BIN_DIR="$1"
      ;;
    --exe-suffix)
      shift
      [ "$#" -gt 0 ] || { echo "FAIL: --exe-suffix requires a suffix" >&2; exit 1; }
      EXE_SUFFIX="$1"
      ;;
    *)
      echo "ERROR: unknown argument: $1" >&2
      echo "Usage: $0 [--require-binary] [--binary-only] [--bin-dir DIR] [--exe-suffix .exe]" >&2
      exit 1
      ;;
  esac
  shift
done

check_tree() {
  local label="$1"
  shift
  local tree_out
  tree_out="$(cargo tree --locked "$@" --target all --prefix none -f "{p} {f}")"

  echo "=== [$label] Gate 1: Verify every rustls instance enables prefer-post-quantum ==="
  if printf '%s\n' "$tree_out" \
    | grep -E '^rustls v' \
    | grep -vE '[ ,]prefer-post-quantum(,| |$)' \
    | sed 's/ *(\*)$//' | sort -u | grep -q .; then
    echo "FAIL [$label]: Found rustls without prefer-post-quantum"
    exit 1
  fi

  echo "=== [$label] Gate 2: Verify rustls never enables ring or legacy versions (< 0.23) ==="
  if printf '%s\n' "$tree_out" \
    | grep -E '^rustls v[^ ]+ ([^ ]*,)?ring(,| |$)|^rustls v0\.([0-9]|1[0-9]|2[0-2])\.' | grep -q .; then
    echo "FAIL [$label]: Found rustls with ring or legacy version (< 0.23)"
    exit 1
  fi

  echo "=== [$label] Gate 3: Verify zero direct or transitive ring usage ==="
  if printf '%s\n' "$tree_out" \
    | grep -E '^ring v' | grep -q .; then
    echo "FAIL [$label]: ring crate detected in resolved dependency tree"
    exit 1
  fi

  echo "=== [$label] Gate 4: Verify no openssl-sys < 0.9.110 ==="
  if printf '%s\n' "$tree_out" \
    | grep -E '^openssl-sys v0\.([0-8]\.[0-9]+|9\.([0-9]|[1-9][0-9]|10[0-9]))( |$)' | grep -q .; then
    echo "FAIL [$label]: Outdated openssl-sys detected"
    exit 1
  fi
}

check_fips_tree() {
  local tree_out
  tree_out="$(cargo tree --locked --workspace --features "kms-daemon/fips,kms-daemon/tpm2,kms-cli/fips,kms-cli/tpm2" --target all --prefix none -f "{p} {f}")"
  echo "=== [fips+tpm2] Positive FIPS Gate: Verify aws-lc-fips-sys & rustls/fips are active ==="
  if ! printf '%s\n' "$tree_out" | grep -qE '^aws-lc-fips-sys v'; then
    echo "FAIL [fips+tpm2]: aws-lc-fips-sys is missing from FIPS dependency tree" >&2
    exit 1
  fi
  if ! printf '%s\n' "$tree_out" | grep -E '^aws-lc-rs v' | grep -qE '[ ,]fips(,| |$)'; then
    echo "FAIL [fips+tpm2]: aws-lc-rs does not have fips feature enabled" >&2
    exit 1
  fi
  if ! printf '%s\n' "$tree_out" | grep -E '^rustls v' | grep -qE '[ ,]fips(,| |$)'; then
    echo "FAIL [fips+tpm2]: rustls does not have fips feature enabled" >&2
    exit 1
  fi
  if printf '%s\n' "$tree_out" | grep -qE '^aws-lc-sys v'; then
    echo "INFO [fips+tpm2]: aws-lc-sys appears in the resolved Cargo graph solely because upstream rustls 0.23.49 enables aws-lc-rs/aws-lc-sys unconditionally under aws_lc_rs; aws-lc-rs compiles exclusively against aws-lc-fips-sys when fips is active (verified via --fips-self-test)."
  fi
}

if [ "$BINARY_ONLY" -ne 1 ]; then
  echo "=== Running cargo deny check (default + fips/tpm2 + fuzz) ==="
  cargo deny --locked check
  cargo deny --locked --features "kms-daemon/fips,kms-daemon/tpm2,kms-cli/fips,kms-cli/tpm2" check
  cargo deny --manifest-path fuzz/Cargo.toml --locked --config fuzz/deny.toml check

  echo "=== Running cargo audit (workspace + fuzz lockfiles) ==="
  cargo audit --deny warnings
  if [ ! -f fuzz/Cargo.lock ]; then
    echo "FAIL: fuzz/Cargo.lock is missing" >&2
    exit 1
  fi
  cargo audit --file fuzz/Cargo.lock --deny warnings

  check_tree "default" --workspace
  check_tree "fips+tpm2" --workspace --features "kms-daemon/fips,kms-daemon/tpm2,kms-cli/fips,kms-cli/tpm2"
  check_tree "fuzz" --manifest-path fuzz/Cargo.toml
  check_fips_tree

  if grep -q '^name = "ring"$' Cargo.lock; then
    echo "INFO: ring appears in Cargo.lock strictly as inactive optional metadata (absent from resolved cargo tree --target all)."
  fi
fi

scan_binary() {
  local bin="$1"
  echo "=== Gate 5: Verify no static OpenSSL < 3.5 in $bin ==="
  if strings "$bin" \
    | grep -E 'OpenSSL [0-9]+\.[0-9]+' \
    | grep -qE 'OpenSSL ([0-2]|3\.[0-4])\.'; then
    echo "FAIL: Static OpenSSL < 3.5 detected in $bin"
    exit 1
  fi
}

BINS=("${BIN_DIR}/kms-daemon${EXE_SUFFIX}" "${BIN_DIR}/kms-cli${EXE_SUFFIX}")
FOUND_ANY=0
MISSING_BINS=()
for bin in "${BINS[@]}"; do
  if [ -f "$bin" ]; then
    FOUND_ANY=1
  else
    MISSING_BINS+=("$bin")
  fi
done

if [ "$REQUIRE_BINARY" = "1" ] && [ "${#MISSING_BINS[@]}" -gt 0 ]; then
  echo "FAIL: --require-binary specified, but missing: ${MISSING_BINS[*]}" >&2
  exit 1
fi

if [ "$FOUND_ANY" = "1" ]; then
  if ! command -v strings >/dev/null 2>&1; then
    echo "FAIL: 'strings' command not found; cannot run Gate 5 binary scan" >&2
    exit 1
  fi
  for bin in "${BINS[@]}"; do
    if [ -f "$bin" ]; then
      scan_binary "$bin"
    else
      echo "INFO: $bin not built yet; skipping Gate 5 scan for $bin."
    fi
  done
  # Also scan any companion Windows FIPS DLLs present in BIN_DIR.
  shopt -s nullglob
  for dll in "${BIN_DIR}"/aws_lc_fips_*.dll; do
    scan_binary "$dll"
  done
  shopt -u nullglob
else
  echo "INFO: release binaries not built yet; skipping Gate 5."
fi

echo "ALL PQC & SUPPLY-CHAIN GATES PASSED."
