# Original PE fixtures. The caller owns the output directory and its cleanup.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$FixtureDirectory,
    [Parameter(Mandatory)][string]$Vcvars,
    [switch]$IncludeX86
)
$ErrorActionPreference = 'Stop'
$source = Join-Path (Split-Path -Parent $PSScriptRoot) 'tests\fixtures'
New-Item -ItemType Directory -Path $FixtureDirectory -Force | Out-Null
Push-Location $FixtureDirectory
try {
    $variants = @('Od', 'O2', 'no-rtti')
    if ($IncludeX86) {
        $variants += 'x86'
    }
    foreach ($variant in $variants) {
        $name = "decompiler-$variant"
        $environment = $Vcvars
        $options = if ($variant -eq 'no-rtti') {
            '/O2 /GR-'
        } elseif ($variant -eq 'x86') {
            $environment = Join-Path (Split-Path -Parent $Vcvars) 'vcvarsamd64_x86.bat'
            '/O2 /GR'
        } else {
            "/$variant /GR"
        }
        # Do not merge identical functions or insert incremental link thunks.
        & cmd.exe /d /c "`"$environment`" && cl /nologo /MD /LD $options /EHsc /Ob0 /Fe$name.dll `"$source\decompiler_layout.c`" `"$source\decompiler_classes.cpp`" /link /INCREMENTAL:NO /OPT:NOICF"
        if ($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath "$name.dll")) {
            throw "Building the $variant decompiler test DLL failed."
        }
    }
} finally {
    Pop-Location
}
