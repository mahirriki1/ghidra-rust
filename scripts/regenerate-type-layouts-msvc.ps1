<#
.SYNOPSIS
Regenerates the native cl type-layout authority files for one architecture.

.DESCRIPTION
Run from a Visual Studio developer shell for the selected architecture
(vcvars64.bat for x64, vcvarsamd64_x86.bat for x86), at the same revision and
LF-normalized sources as Linux. The test harness checks that cl targets the
requested architecture and that corpus.c and enums.c are current, compiles
each with cl (/TC /std:c11 and /TP /std:c++17, /DTL_DUMP), runs the program,
validates the complete dump (target check, every applicable record and named
member, no read-back errors) and replaces only
tests/fixtures/type_layouts/<triple>.txt and enums/<triple>.txt for this
architecture. It then compares the measurements with the port, the files and
divergences.txt; a failure there leaves the new files in place for review.

.PARAMETER Arch
x64 (x86_64-pc-windows-msvc) or x86 (i686-pc-windows-msvc).
#>
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('x64', 'x86')]
    [string]$Arch
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Set-Location (Split-Path -Parent $PSScriptRoot)

if (-not (Get-Command cl.exe -ErrorAction SilentlyContinue)) {
    throw 'cl.exe is not on PATH; open a Visual Studio developer shell (vcvars64.bat or vcvarsamd64_x86.bat).'
}
$banner = (cmd /c 'cl.exe 2>&1' | Out-String)
if ($banner -notmatch "Microsoft \(R\) C/C\+\+ Optimizing Compiler.* for $Arch") {
    throw "cl.exe in this shell does not target ${Arch}:`n$banner"
}

$env:GHIDRA_RUST_LAYOUT_ORACLE = 'write-cl'
$env:GHIDRA_RUST_LAYOUT_CL_ARCH = $Arch
try {
    cargo test --locked --test type_layouts compilers_agree_with_port -- --nocapture
    if ($LASTEXITCODE -ne 0) {
        throw "cl $Arch layout regeneration or comparison failed (exit $LASTEXITCODE)"
    }
}
finally {
    Remove-Item Env:GHIDRA_RUST_LAYOUT_ORACLE, Env:GHIDRA_RUST_LAYOUT_CL_ARCH -ErrorAction SilentlyContinue
}
