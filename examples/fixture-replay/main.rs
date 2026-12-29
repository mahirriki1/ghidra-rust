//! Development-only arithmetic fixture. No executable, PID, debugger command,
//! memory address or remote endpoint can be supplied to this tool.
#[cfg(all(any(windows, target_os = "linux"), target_arch = "x86_64"))]
mod model;
#[cfg(all(windows, target_arch = "x86_64"))]
mod native;

#[cfg(all(any(windows, target_os = "linux"), target_arch = "x86_64"))]
fn run() -> Result<(), String> {
    use ghidra_rust::debugger::trace::store;
    use std::path::Path;

    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match args.as_slice() {
        #[cfg(all(windows, target_arch = "x86_64"))]
        [mode] if mode == "--arithmetic-child" => {
            std::process::exit(native::arithmetic() as i32)
        }
        #[cfg(all(windows, target_arch = "x86_64"))]
        [mode, path] if mode == "record" => {
            let (trace, guard) = native::capture(None)?;
            model::check(&trace)?;
            store::save(Path::new(path), &trace, true, &[guard])?;
            println!("Recorded all 13 arithmetic transitions and the final return site.");
        }
        [mode, path] if mode == "replay" => {
            let trace = store::load(Path::new(path))?;
            let steps = model::check(&trace)?;
            for (i, state) in steps.iter().enumerate() {
                println!("{:2}   +{:02x}   eax={:2}  ecx={}", i+1, state.pc, state.sum, state.counter);
            }
            println!("The arithmetic model reproduced all 13 transitions and reached eax=42 at ret.");
        }
        [mode, first, second] if mode == "compare" => {
            let a = store::load(Path::new(first))?;
            let b = store::load(Path::new(second))?;
            model::compare(&a, &b)?;
            println!("Both captures agree at all 14 arithmetic states.");
        }
        #[cfg(all(windows, target_arch = "x86_64"))]
        [mode, path] if mode == "rerun" => {
            let trace = store::load(Path::new(path))?;
            model::check(&trace)?;
            let (observed, _) = native::capture(Some(&trace.header))?;
            model::compare(&trace, &observed)?;
            println!("The local fixture reproduced all 14 states under the Windows debugger.");
        }
        _ => return Err("Usage: fixture-replay replay FILE | compare FIRST SECOND | record NEW_FILE (Windows) | rerun FILE (Windows)".into()),
    }
    Ok(())
}

#[cfg(not(all(any(windows, target_os = "linux"), target_arch = "x86_64")))]
fn run() -> Result<(), String> {
    Err("Fixture replay requires the x64 Linux or Windows trace reader".into())
}

fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            std::process::ExitCode::FAILURE
        }
    }
}
