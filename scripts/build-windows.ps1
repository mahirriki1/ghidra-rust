# Run from PowerShell on Windows with Rust/MSVC tools installed. No downloads or
# system configuration changes are performed by this script. Tests run by
# default; run them locally before pushing. GitHub CI passes -SkipTests and
# only builds, lints, and packages.
[CmdletBinding()]
param([switch]$SkipTests)

$ErrorActionPreference = 'Stop'
if ([Environment]::OSVersion.Platform -ne 'Win32NT') {
    throw 'Run this script on native Windows x64.'
}

$root = Split-Path $PSScriptRoot -Parent
$previousUpdaterDriver = $env:GHIDRA_RUST_TEST_UPDATER_DRIVER
$previousNotices = $env:GHIDRA_RUST_EMBEDDED_NOTICES
$previousFixture = $env:GHIDRA_RUST_TEST_PE
$previousListingFixture = $env:GHIDRA_RUST_TEST_PE_LISTING
$previousDwarfFixture = $env:GHIDRA_RUST_TEST_PE_DWARF
$previousCallerFixture = $env:GHIDRA_RUST_TEST_PE_DWARF_CALLER
$previousCppFixture = $env:GHIDRA_RUST_TEST_PE_CPP
$previousRecords = $env:GHIDRA_RUST_TEST_RECORDS
$previousRecordsPdb = $env:GHIDRA_RUST_TEST_RECORDS_PDB
$previousRecordsDwarf = $env:GHIDRA_RUST_TEST_RECORDS_DWARF
$previousRecordsX86 = $env:GHIDRA_RUST_TEST_RECORDS_X86
$previousRecordsArm64 = $env:GHIDRA_RUST_TEST_RECORDS_ARM64
$previousDarwin = $env:GHIDRA_RUST_TEST_X64_MACHO
$previousElf = $env:GHIDRA_RUST_TEST_RECORDS_ELF
$previousDecompilerFixtures = $env:GHIDRA_RUST_TEST_DECOMPILER_PE
$previousIndirect = $env:GHIDRA_RUST_TEST_INDIRECT
$previousInsights = $env:GHIDRA_RUST_TEST_INSIGHTS
$previousPrototypeClang = $env:GHIDRA_RUST_TEST_PROTOTYPE_CLANG
$previousPrototypeLink = $env:GHIDRA_RUST_TEST_PROTOTYPE_LINK
Push-Location $root
try {
    $compiler = & rustc -vV
    if ($LASTEXITCODE -ne 0 -or $compiler -notcontains 'host: x86_64-pc-windows-msvc') {
        throw 'Select the x86_64-pc-windows-msvc Rust toolchain (see docs/windows.md).'
    }
    $target = 'x86_64-pc-windows-msvc'
    # The same target directory the packager uses: a nonempty CARGO_TARGET_DIR,
    # otherwise Cargo metadata (which includes Cargo config).
    $targetDir = $env:CARGO_TARGET_DIR
    if ([string]::IsNullOrEmpty($targetDir)) {
        # Windows PowerShell 5 otherwise decodes cargo's UTF-8 JSON using the
        # OEM code page, corrupting paths under Unicode user profiles.
        $previousEncoding = [Console]::OutputEncoding
        try {
            [Console]::OutputEncoding = New-Object Text.UTF8Encoding($false)
            $metadataText = & cargo metadata --locked --format-version 1 --no-deps
            $cargoExit = $LASTEXITCODE
        } finally {
            [Console]::OutputEncoding = $previousEncoding
        }
        if ($cargoExit -ne 0) { throw 'cargo metadata failed; fetch the locked dependencies first.' }
        $targetDir = (($metadataText -join "`n") | ConvertFrom-Json).target_directory
    }
    # PowerShell's current location can differ from the process/.NET current
    # directory, especially when invoked through rustup or WSL interop.
    if (![IO.Path]::IsPathRooted($targetDir)) { $targetDir = Join-Path $root $targetDir }
    $targetDir = [IO.Path]::GetFullPath($targetDir)
    $fixtureDir = Join-Path $targetDir 'windows-fixture'
    New-Item -ItemType Directory -Force -Path $fixtureDir | Out-Null
    $vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
    if (!(Test-Path -LiteralPath $vswhere)) {
        throw 'Install Visual Studio Build Tools with Desktop development with C++ and the Windows SDK.'
    }
    $vs = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    if ($LASTEXITCODE -ne 0 -or !$vs) { throw 'An x64 MSVC C++ toolchain is required.' }
    $vcvars = Join-Path $vs 'VC\Auxiliary\Build\vcvars64.bat'
    if (!$SkipTests) {
        $fixture = Join-Path $fixtureDir 'sample.exe'
        $source = Join-Path $root 'tests\fixtures\sample.c'
        # Keep all compiler/linker products out of the source tree. Disable
        # incremental-link thunks so exported functions point at their actual code.
        & cmd.exe /d /c "`"$vcvars`" && cl /nologo /Od /Zi /Fo`"$fixtureDir\sample.obj`" /Fd`"$fixtureDir\compiler.pdb`" /Fe`"$fixture`" `"$source`" /link /INCREMENTAL:NO /PDB:`"$fixtureDir\sample.pdb`" /EXPORT:branch_loop /EXPORT:base64_message /EXPORT:aes_sbox_prefix"
        if ($LASTEXITCODE -ne 0) { throw 'Building the original PE fixture failed.' }
        $env:GHIDRA_RUST_TEST_PE = $fixture
        # Compile only our assertions against the installed SDK. No user
        # header or generated analysis input goes through this compiler.
        $contextChecks = Join-Path $root 'tests\fixtures\windows_context.cpp'
        & cmd.exe /d /c "`"$vcvars`" && cl /nologo /std:c++17 /permissive- /Zs `"$contextChecks`""
        if ($LASTEXITCODE -ne 0) { throw 'The Windows SDK layout assertions failed.' }
        # Bundled LLVM is mandatory for the independent DWARF-in-PE fixture.
        $llvm = Join-Path $vs 'VC\Tools\Llvm\x64\bin'
        $clang = Join-Path $llvm 'clang.exe'
        $lld = Join-Path $llvm 'lld-link.exe'
        if (!(Test-Path -LiteralPath $clang) -or !(Test-Path -LiteralPath $lld)) {
            throw 'DWARF PE tests require the VS Build Tools bundled LLVM clang and lld-link (C++ Clang tools for Windows).'
        }
        # The prototype tests compile their own freestanding ABI fixtures in
        # per-test temporary directories, including cross-target objects.
        $env:GHIDRA_RUST_TEST_PROTOTYPE_CLANG = $clang
        $env:GHIDRA_RUST_TEST_PROTOTYPE_LINK = $lld
        $dwarfFixture = Join-Path $fixtureDir 'sample-dwarf.exe'
        # /DEBUG:DWARF retains .debug_* sections and the COFF symbol table;
        # exported exact entries also make the original fixture navigable.
        & cmd.exe /d /c "`"$vcvars`" && `"$clang`" --target=x86_64-pc-windows-msvc -O0 -g -gdwarf-4 -fno-inline -fuse-ld=lld -o `"$dwarfFixture`" `"$source`" -Wl,/debug:dwarf,/incremental:no,/opt:noref,/export:main,/export:decode_xor,/export:branch_loop"
        if ($LASTEXITCODE -ne 0) { throw 'Building the mandatory original DWARF PE fixture failed.' }
        $env:GHIDRA_RUST_TEST_PE_DWARF = $dwarfFixture

        # The same unowned instruction ranges are used by the ELF and PE tests.
        $listingObject = Join-Path $fixtureDir 'listing-edits.obj'
        $listingFixture = Join-Path $fixtureDir 'listing-edits.exe'
        & $clang --target=x86_64-pc-windows-msvc -c (Join-Path $root 'tests/fixtures/listing_edits.S') -o $listingObject
        if ($LASTEXITCODE -ne 0) { throw 'Assembling the PE listing fixture failed.' }
        & $lld /entry:main /subsystem:console /nodefaultlib /export:ordinary "/out:$listingFixture" $listingObject
        if ($LASTEXITCODE -ne 0) { throw 'Linking the PE listing fixture failed.' }
        $env:GHIDRA_RUST_TEST_PE_LISTING = $listingFixture

        # Keep caller and support code untyped. Only the callee emits DWARF.
        $callerFixture = Join-Path $fixtureDir 'dwarf-caller.dll'
        $callerObjects = @()
        foreach ($unit in @('debug_caller_submit', 'debug_caller_schedule', 'debug_caller_windows_stubs')) {
            $unitSource = Join-Path $root "tests/fixtures/$unit.c"
            $unitObject = Join-Path $fixtureDir "$unit.obj"
            $debugFlags = @()
            if ($unit -eq 'debug_caller_schedule') { $debugFlags = @('-g', '-gdwarf-4') }
            & $clang --target=x86_64-pc-windows-msvc -O2 -ffreestanding -fno-stack-protector @debugFlags -c $unitSource -o $unitObject
            if ($LASTEXITCODE -ne 0) { throw "Compiling the DWARF PE caller fixture unit $unit failed." }
            $callerObjects += $unitObject
        }
        & $lld /dll /noentry /nodefaultlib /debug:dwarf /opt:noref /export:sample_entry /export:sample_entry_positive /export:sample_schedule "/out:$callerFixture" @callerObjects
        if ($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath $callerFixture)) {
            throw 'Linking the DWARF PE caller fixture failed.'
        }
        $env:GHIDRA_RUST_TEST_PE_DWARF_CALLER = $callerFixture

        # An MSVC C++ DLL whose decorated exports must stay raw.
        $cppFixture = Join-Path $fixtureDir 'demangle.dll'
        $cppSource = Join-Path $root 'tests\fixtures\demangle_program.cpp'
        & cmd.exe /d /c "`"$vcvars`" && cl /nologo /Od /LD /Fo`"$fixtureDir\demangle.obj`" /Fe`"$cppFixture`" `"$cppSource`" /link /INCREMENTAL:NO"
        if ($LASTEXITCODE -ne 0) { throw 'Building the original C++ DLL fixture failed.' }
        $env:GHIDRA_RUST_TEST_PE_CPP = $cppFixture

        # Identical original declarations with CodeView and embedded DWARF.
        # Do not execute either DLL. Both have no entry and no CRT dependency.
        $declarations = Join-Path $root 'tests\fixtures\debug_records.cpp'
        $records = Join-Path $fixtureDir 'records.dll'
        $pdb = Join-Path $fixtureDir 'records.pdb'
        $dwarf = Join-Path $fixtureDir 'records-dwarf.dll'
        & cmd.exe /d /c "`"$vcvars`" && cl /nologo /std:c++17 /Z7 /Od /GS- /GR- /c `"$declarations`" /Fo`"$fixtureDir\records.obj`" && link /nologo /dll /noentry /nodefaultlib /debug:full /incremental:no /opt:noref /pdb:`"$pdb`" /out:`"$records`" `"$fixtureDir\records.obj`""
        if ($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath $pdb)) { throw 'Building the matched PE and PDB fixtures failed.' }
        & $clang --target=x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -fno-exceptions -fno-rtti -g -gdwarf-4 -O0 -c $declarations -o "$fixtureDir\records-dwarf.obj"
        if ($LASTEXITCODE -ne 0) { throw 'Compiling the DWARF declaration fixture failed.' }
        & $lld /dll /nodefaultlib /noentry /debug:dwarf /opt:noref "/out:$dwarf" "$fixtureDir\records-dwarf.obj"
        if ($LASTEXITCODE -ne 0) { throw 'Linking the DWARF declaration fixture failed.' }
        $env:GHIDRA_RUST_TEST_RECORDS = $records
        $env:GHIDRA_RUST_TEST_RECORDS_PDB = $pdb
        $env:GHIDRA_RUST_TEST_RECORDS_DWARF = $dwarf

        # Cross-compile the same freestanding declarations without an SDK.
        # Rust's LLD supports these targets on the native Windows host.
        $sysroot = & rustc --print sysroot
        if ($LASTEXITCODE -ne 0) { throw 'Could not locate the Rust linker.' }
        $rustLld = Join-Path $sysroot "lib\rustlib\$target\bin\rust-lld.exe"
        $darwin = Join-Path $fixtureDir 'darwin'
        $elf = Join-Path $fixtureDir 'records.elf'
        $flags = @('-ffreestanding', '-fno-stack-protector', '-fno-exceptions', '-fno-rtti', '-g', '-O0', '-c')
        foreach ($machine in @('i686', 'aarch64')) {
            $base = Join-Path $fixtureDir "records-$machine"
            & $clang "--target=$machine-pc-windows-msvc" @flags -gcodeview -fstandalone-debug -fno-eliminate-unused-debug-types $declarations -o "$base.obj"
            if ($LASTEXITCODE -ne 0) { throw "Compiling the $machine CodeView fixture failed." }
            & $lld /dll /noentry /nodefaultlib /debug:full /incremental:no /opt:noref "/pdb:$base.pdb" "/out:$base.dll" "/implib:$base.lib" "$base.obj"
            if ($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath "$base.pdb")) { throw "Linking the $machine PDB fixture failed." }
        }
        $env:GHIDRA_RUST_TEST_RECORDS_X86 = Join-Path $fixtureDir 'records-i686.dll'
        $env:GHIDRA_RUST_TEST_RECORDS_ARM64 = Join-Path $fixtureDir 'records-aarch64.dll'
        & $clang --target=x86_64-apple-darwin @flags -gdwarf-4 $declarations -o "$darwin.o"
        if ($LASTEXITCODE -ne 0) { throw 'Compiling the x86-64 Darwin fixture failed.' }
        & $rustLld -flavor darwin -arch x86_64 -platform_version macos 11.0 11.0 -e _plus_weight -o $darwin "$darwin.o"
        if ($LASTEXITCODE -ne 0) { throw 'Linking the x86-64 Darwin fixture failed.' }
        & $clang --target=x86_64-linux-gnu @flags -gdwarf-5 $declarations -o "$elf.o"
        if ($LASTEXITCODE -ne 0) { throw 'Compiling the DWARF 5 ELF fixture failed.' }
        & $rustLld -flavor gnu -e plus_weight -o $elf "$elf.o"
        if ($LASTEXITCODE -ne 0) { throw 'Linking the DWARF 5 ELF fixture failed.' }
        $env:GHIDRA_RUST_TEST_X64_MACHO = $darwin
        $env:GHIDRA_RUST_TEST_RECORDS_ELF = $elf
        # Fixed caller joins, separately optimized callees. No fixture runs.
        $indirect = @()
        foreach ($abi in 'windows-msvc', 'linux-gnu') {
            $base = Join-Path $fixtureDir "indirect-$abi"
            & $clang "--target=x86_64-$abi" -c tests/fixtures/correctness/indirect.S -o "$base.obj"
            if ($LASTEXITCODE -ne 0) { throw "Assembling indirect calls for $abi failed." }
            foreach ($opt in 'O0', 'O2') {
                & $clang "--target=x86_64-$abi" -ffreestanding "-$opt" -c tests/fixtures/correctness/indirect.c -o "$base-$opt.obj"
                if ($LASTEXITCODE -ne 0) { throw "Compiling indirect callees for $abi failed." }
                foreach ($symbols in 'symbols', 'stripped') {
                    if ($abi -eq 'windows-msvc') {
                        $image = "$base-$opt-$symbols.exe"
                        $debugFlag = if ($symbols -eq 'symbols') { '/debug:dwarf' } else { '/debug:none' }
                        & $lld /entry:probe /nodefaultlib /subsystem:console $debugFlag "/out:$image" "$base.obj" "$base-$opt.obj"
                    } else {
                        $image = "$base-$opt-$symbols.elf"
                        $stripFlags = if ($symbols -eq 'stripped') { @('-s') } else { @() }
                        & $rustLld -flavor gnu -e probe @stripFlags -o $image "$base.obj" "$base-$opt.obj"
                    }
                    if ($LASTEXITCODE -ne 0) { throw "Linking $image failed." }
                    $indirect += $image
                }
            }
        }
        $insights = Join-Path $fixtureDir 'insights.elf'
        & $clang --target=x86_64-linux-gnu -c tests/fixtures/correctness/insights.S -o "$insights.o"
        if ($LASTEXITCODE -ne 0) { throw 'Assembling instruction evidence failed.' }
        & $rustLld -flavor gnu -e split_slots -o $insights "$insights.o"
        if ($LASTEXITCODE -ne 0) { throw 'Linking instruction evidence failed.' }
        $env:GHIDRA_RUST_TEST_INSIGHTS = $insights
        $env:GHIDRA_RUST_TEST_INDIRECT = $indirect -join [IO.Path]::PathSeparator
        & "$PSScriptRoot\build-decompiler-fixtures.ps1" -FixtureDirectory $fixtureDir -Vcvars $vcvars
        $env:GHIDRA_RUST_TEST_DECOMPILER_PE = $fixtureDir
    }

    $env:GHIDRA_RUST_EMBEDDED_NOTICES = & python "$PSScriptRoot/embed-notices.py" --target $target
    if ($LASTEXITCODE -ne 0) { throw 'Collecting embedded dependency notices failed (Python 3 is required).' }

    & cargo fmt --all --check
    if ($LASTEXITCODE -ne 0) { throw 'Formatting check failed.' }
    if (!$SkipTests) {
        & cargo build --locked --target $target --example updater-test-driver
        if ($LASTEXITCODE -ne 0) { throw 'Building the updater process fixture failed.' }
        $env:GHIDRA_RUST_TEST_UPDATER_DRIVER = Join-Path $targetDir "$target/debug/examples/updater-test-driver.exe"
        # Tests use workers with the test-only fault hook; distributables never do.
        & cargo test --locked --target $target --features test-hooks
        if ($LASTEXITCODE -ne 0) { throw 'Windows tests failed.' }
        & cargo clippy --workspace --all-targets --locked --target $target --features test-hooks -- -D warnings
        if ($LASTEXITCODE -ne 0) { throw 'Windows test-hooks Clippy check failed.' }
    }
    & cargo clippy --workspace --all-targets --locked --target $target -- -D warnings
    if ($LASTEXITCODE -ne 0) { throw 'Windows Clippy check failed.' }
    & cargo build --release --locked --target $target
    if ($LASTEXITCODE -ne 0) { throw 'Windows release build failed.' }
    if (!$SkipTests) {
        & cargo build --release --locked --target $target --example updater-test-driver
        if ($LASTEXITCODE -ne 0) { throw 'Building the release updater fixture failed.' }
        $env:GHIDRA_RUST_TEST_UPDATER_DRIVER = Join-Path $targetDir "$target/release/examples/updater-test-driver.exe"
        & cargo test --release --locked --target $target --features test-hooks --test windows_updater
        if ($LASTEXITCODE -ne 0) { throw 'Windows release updater lifecycle tests failed.' }
        # The release EXE uses the Windows GUI subsystem. Test its inherited worker
        # pipes explicitly; the debug/console-subsystem test cannot establish this.
        & cargo test --release --locked --target $target --features test-hooks --test debug_info
        if ($LASTEXITCODE -ne 0) { throw 'Release DWARF PE fixture tests failed.' }
        & cargo test --release --locked --target $target --features test-hooks --test debug_records
        if ($LASTEXITCODE -ne 0) { throw 'Release debug declaration tests failed.' }
        & cargo test --release --locked --target $target --features test-hooks --test windows_worker
        if ($LASTEXITCODE -ne 0) { throw 'Windows release worker/project test failed.' }
        & cargo test --release --locked --target $target --features test-hooks --test decompiler_native
        if ($LASTEXITCODE -ne 0) { throw 'Windows release decompiler fixtures failed.' }
        & cargo test --release --locked --target $target --features test-hooks --test aarch64
        if ($LASTEXITCODE -ne 0) { throw 'AArch64 release worker/project test failed.' }
        & cargo test --release --locked --target $target --features test-hooks --test riscv
        if ($LASTEXITCODE -ne 0) { throw 'RISC-V release worker/project test failed.' }
        & cargo test --release --locked --target $target --features test-hooks --test headless
        if ($LASTEXITCODE -ne 0) { throw 'Release headless API tests failed.' }
        & cargo test --release --locked --target $target --features test-hooks --test headless_queries
        if ($LASTEXITCODE -ne 0) { throw 'Release headless query tests failed.' }
        # The test-hooks tests relinked the release executables; restore the
        # distributable build before packaging.
        & cargo build --release --locked --target $target
        if ($LASTEXITCODE -ne 0) { throw 'Windows release build failed.' }
    }
    # The packager probes its staged copies of this exact pair for the
    # test-only worker fault hook before publishing anything.
    & "$PSScriptRoot\package-windows.ps1" -TargetDirectory $targetDir -Target $target
} finally {
    $env:GHIDRA_RUST_TEST_UPDATER_DRIVER = $previousUpdaterDriver
    $env:GHIDRA_RUST_EMBEDDED_NOTICES = $previousNotices
    $env:GHIDRA_RUST_TEST_PE = $previousFixture
    $env:GHIDRA_RUST_TEST_PE_LISTING = $previousListingFixture
    $env:GHIDRA_RUST_TEST_PE_CPP = $previousCppFixture
    $env:GHIDRA_RUST_TEST_RECORDS = $previousRecords
    $env:GHIDRA_RUST_TEST_RECORDS_PDB = $previousRecordsPdb
    $env:GHIDRA_RUST_TEST_RECORDS_DWARF = $previousRecordsDwarf
    $env:GHIDRA_RUST_TEST_RECORDS_X86 = $previousRecordsX86
    $env:GHIDRA_RUST_TEST_RECORDS_ARM64 = $previousRecordsArm64
    $env:GHIDRA_RUST_TEST_X64_MACHO = $previousDarwin
    $env:GHIDRA_RUST_TEST_RECORDS_ELF = $previousElf
    $env:GHIDRA_RUST_TEST_DECOMPILER_PE = $previousDecompilerFixtures
    $env:GHIDRA_RUST_TEST_INDIRECT = $previousIndirect
    $env:GHIDRA_RUST_TEST_INSIGHTS = $previousInsights
    $env:GHIDRA_RUST_TEST_PE_DWARF = $previousDwarfFixture
    $env:GHIDRA_RUST_TEST_PE_DWARF_CALLER = $previousCallerFixture
    $env:GHIDRA_RUST_TEST_PROTOTYPE_CLANG = $previousPrototypeClang
    $env:GHIDRA_RUST_TEST_PROTOTYPE_LINK = $previousPrototypeLink
    Pop-Location
}
