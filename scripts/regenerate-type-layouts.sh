#!/usr/bin/env bash
# Regenerate the type-layout oracle fixtures in tests/fixtures/type_layouts:
# rewrite corpus.c from the generator in tests/type_layouts.rs, rewrite each
# <target>.txt from clang's -fdump-record-layouts output for all seven ABIs,
# then compare native gcc (and gcc -m32 when available) and the port with
# them. Expected layouts always come from compilers, never from the port.
# Needs clang on PATH (or CLANG=/path/to/clang).
set -euo pipefail
cd "$(dirname "$0")/.."
GHIDRA_RUST_LAYOUT_ORACLE=write cargo test --locked --test type_layouts compilers_agree_with_port -- --nocapture
