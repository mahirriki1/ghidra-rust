# Original PE fixtures. The caller owns the output directory and its cleanup.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$FixtureDirectory,
    [Parameter(Mandatory)][string]$Vcvars,
    [switch]$IncludeX86,
    [string]$Arm64Clang,
    [string]$Arm64Linker
)
$ErrorActionPreference = 'Stop'
if ([bool]$Arm64Clang -ne [bool]$Arm64Linker) {
    throw 'Supply both -Arm64Clang and -Arm64Linker to build the freestanding ARM64 inputs.'
}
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
    if ($Arm64Clang) {
        # No ARM64 runtime or emulator is required. These original C images
        # are inputs for the native x64 analysis worker only.
        foreach ($level in @('0', '2')) {
            $name = "decompiler-arm64-O$level"
            & $Arm64Clang --no-default-config --target=aarch64-pc-windows-msvc "-O$level" -ffreestanding -fno-stack-protector -fno-inline -c "$source\decompiler_layout.c" -o "$name.obj"
            if ($LASTEXITCODE -ne 0) { throw "Compiling $name failed." }
            & $Arm64Linker /dll /machine:arm64 /noentry /nodefaultlib /incremental:no /opt:noicf "/out:$name.dll" "$name.obj"
            if ($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath "$name.dll")) {
                throw "Linking $name failed."
            }
        }
    }
} finally {
    Pop-Location
}
