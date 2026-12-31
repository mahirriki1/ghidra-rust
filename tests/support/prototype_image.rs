//! Build the same original source for native worker and desktop tests.
//! The linked freestanding images are static analysis inputs only.
use std::path::{Path, PathBuf};
use std::process::Command;

pub fn build(directory: &Path, target: &str) -> Option<PathBuf> {
    let Some(clang) = std::env::var_os("GHIDRA_RUST_TEST_PROTOTYPE_CLANG") else {
        eprintln!("Use scripts/build-windows.ps1 for the compiled prototype fixtures");
        return None;
    };
    let mut link = PathBuf::from(
        std::env::var_os("GHIDRA_RUST_TEST_PROTOTYPE_LINK")
            .expect("Set GHIDRA_RUST_TEST_PROTOTYPE_LINK to lld-link alongside Clang"),
    );
    let elf = target.ends_with("-linux-gnu");
    if elf {
        link.set_file_name("ld.lld.exe");
        if !link.is_file() {
            eprintln!("Install ld.lld alongside lld-link to exercise linked {target} on Windows");
            return None;
        }
    }
    let source = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/prototype_abi.c"
    );
    let compile = Command::new(clang)
        .current_dir(directory)
        .arg("--no-default-config")
        .arg(format!("--target={target}"))
        .args([
            "-O0",
            "-g",
            "-gdwarf-4",
            "-ffreestanding",
            "-DPROTOTYPE_RUNTIME",
            "-fno-pie",
            "-fno-stack-protector",
            "-fno-inline",
            "-c",
            source,
            "-o",
            "prototype.obj",
        ])
        .output()
        .unwrap();
    assert!(compile.status.success(), "{target}: {compile:?}");
    let mut command = Command::new(link);
    command.current_dir(directory);
    if elf {
        command.args([
            "-e",
            "fixture_entry",
            "-o",
            "prototype.exe",
            "prototype.obj",
        ]);
    } else {
        command.args([
            "/nodefaultlib",
            "/subsystem:console",
            "/entry:fixture_entry",
            "/debug:dwarf",
            "/opt:noref",
            "/out:prototype.exe",
            "prototype.obj",
        ]);
    }
    let linked = command.output().unwrap();
    assert!(linked.status.success(), "{target}: {linked:?}");
    Some(directory.join("prototype.exe"))
}
