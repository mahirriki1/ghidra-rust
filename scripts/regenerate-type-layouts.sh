#!/usr/bin/env bash
# Regenerate the Clang-produced type-layout oracle fixtures under
# tests/fixtures/type_layouts: rewrite corpus.c and enums.c from the
# generators in tests/type_layouts.rs, rewrite each Clang-authority
# <target>.txt (and enums/<target>.txt) from clang's -fdump-record-layouts
# output, and rewrite the Clang companions clang/<target>.txt for the x86
# and x64 Windows targets. The native cl authority files for those targets
# are never written here; regenerate them on Windows with
# scripts/regenerate-type-layouts-msvc.ps1. Afterwards native gcc (and
# gcc -m32 when its probe builds and runs) and the port are compared with
# the files. Expected layouts always come from compilers, never from the port.
# Needs clang on PATH (or CLANG=/path/to/clang). Set
# GHIDRA_RUST_REQUIRE_GCC_M32=1 on a multilib validation host.
set -euo pipefail
cd "$(dirname "$0")/.."
GHIDRA_RUST_LAYOUT_ORACLE=write cargo test --locked --test type_layouts compilers_agree_with_port -- --nocapture
