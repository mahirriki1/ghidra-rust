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
    foreach ($optimization in @('Od', 'O2')) {
        $name = "decompiler-$optimization"
        # Do not merge identical functions or insert incremental link thunks.
        & cmd.exe /d /c "`"$Vcvars`" && cl /nologo /MD /LD /GR /EHsc /$optimization /Ob0 /Fe$name.dll `"$source\decompiler_layout.c`" `"$source\decompiler_classes.cpp`" /link /INCREMENTAL:NO /OPT:NOICF"
        if ($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath "$name.dll")) {
            throw "Building the /$optimization decompiler test DLL failed."
        }
    }
} finally {
    Pop-Location
}
