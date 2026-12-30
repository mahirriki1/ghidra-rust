#!/usr/bin/env bash
# Build, check and package on native Linux x64. Does not install or publish.
# Tests run by default; run them locally before pushing. GitHub CI passes
# --skip-tests and only builds, lints, and packages.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

run_tests=1
for argument in "$@"; do
    case "$argument" in
        --skip-tests) run_tests=0 ;;
        *)
            echo "Usage: $0 [--skip-tests]" >&2
            exit 2
            ;;
    esac
done

if [[ "$(uname -s)" != Linux || "$(uname -m)" != x86_64 ]]; then
    echo 'Run this script natively on GNU/Linux x64.' >&2
    exit 1
fi
if [[ "${CARGO_BUILD_TARGET:-x86_64-unknown-linux-gnu}" != x86_64-unknown-linux-gnu ]]; then
    echo 'Use the native x86_64-unknown-linux-gnu build target.' >&2
    exit 1
fi
tools=(cargo rustc pkg-config strip readelf python3)
if ((run_tests)); then
    tools+=(gcc g++ clang objdump bwrap)
fi
for tool in "${tools[@]}"; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "Required build/test tool is missing: $tool (see docs/releases.md)." >&2
        exit 1
    fi
done
if ! rustc -vV | grep -x 'host: x86_64-unknown-linux-gnu' >/dev/null; then
    echo 'Select a native x86_64-unknown-linux-gnu Rust toolchain.' >&2
    exit 1
fi

export GHIDRA_RUST_EMBEDDED_NOTICES
GHIDRA_RUST_EMBEDDED_NOTICES=$(python3 scripts/embed-notices.py --target x86_64-unknown-linux-gnu)

cargo fmt --all --check
if ((run_tests)); then
    python3 -m unittest discover -s scripts -p 'test_*.py'
    # Tests use workers with the test-only fault hook; distributables never do.
    cargo test --locked --features test-hooks
    cargo clippy --workspace --all-targets --locked --features test-hooks -- -D warnings
fi
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo build --release --locked
if ((run_tests)); then
    # Exercise the actual optimized worker and persisted project round trip.
    cargo test --release --locked --test worker_process
    cargo test --release --locked --test linux_worker
    cargo test --release --locked --test aarch64
    cargo test --release --locked --test riscv
    cargo test --release --locked --test headless
fi
# The final distributable build (no test hooks) names the exact pair to
# package; the packager probes its staged copies for the test-only fault hook.
artifacts=$(mktemp)
trap 'rm -f -- "$artifacts"' EXIT
cargo build --release --locked --bins --message-format=json-render-diagnostics >"$artifacts"
python3 scripts/package-linux.py --cargo-artifacts "$artifacts"
