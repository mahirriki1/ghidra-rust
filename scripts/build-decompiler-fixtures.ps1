# Original PE fixtures. The caller owns the output directory and its cleanup.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$FixtureDirectory,
    [Parameter(Mandatory)][string]$Vcvars
)
$ErrorActionPreference = 'Stop'
$source = Join-Path (Split-Path -Parent $PSScriptRoot) 'tests\fixtures'
New-Item -ItemType Directory -Path $FixtureDirectory -Force | Out-Null
Push-Location $FixtureDirectory
try {
    foreach ($variant in @('Od', 'O2', 'no-rtti')) {
        $name = "decompiler-$variant"
        $options = if ($variant -eq 'no-rtti') { '/O2 /GR-' } else { "/$variant /GR" }
        # Do not merge identical functions or insert incremental link thunks.
        & cmd.exe /d /c "`"$Vcvars`" && cl /nologo /MD /LD $options /EHsc /Ob0 /Fe$name.dll `"$source\decompiler_layout.c`" `"$source\decompiler_classes.cpp`" /link /INCREMENTAL:NO /OPT:NOICF"
        if ($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath "$name.dll")) {
            throw "Building the $variant decompiler test DLL failed."
        }
    }
} finally {
    Pop-Location
}
