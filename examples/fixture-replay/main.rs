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
        [mode, path, flag, index] if mode == "replay" && flag == "--at" => {
            let index = index.to_str().and_then(|s| s.parse().ok())
                .ok_or("Choose a decimal stop number from 1 to 14")?;
            let trace = store::load(Path::new(path))?;
            let (before, after) = model::transition(&trace, index)?;
            println!("Stop {index}  +{:02x}  eax={}  ecx={}  {}", before.pc, before.sum, before.counter, before.operation());
            if let Some(next) = after {
                println!("Next    +{:02x}  eax={}  ecx={}", next.pc, next.sum, next.counter);
            } else {
                println!("End of the model. The return instruction was not replayed.");
            }
        }
        [mode, first, second] if mode == "compare" => {
            let a = store::load(Path::new(first))?;
            let b = store::load(Path::new(second))?;
            model::compare(&a, &b)?;
            println!("Both captures agree at all 14 arithmetic states.");
        }
        #[cfg(all(windows, target_arch = "x86_64"))]
        [mode, path, rest @ ..] if mode == "rerun" => {
            let output = match rest {
                [] => None,
                [flag, new] if flag == "--save" => Some(Path::new(new)),
                _ => return Err("Usage: fixture-replay rerun FILE [--save NEW_FILE]".into()),
            };
            let trace = store::load(Path::new(path))?;
            model::check(&trace)?;
            let (observed, guard) = native::capture(Some(&trace.header))?;
            model::compare(&trace, &observed)?;
            if let Some(destination) = output {
                // Return only fresh, locally redacted stops. Never copy fields
                // from the supplied recording into an outgoing file.
                store::save(destination, &observed, true, &[guard])?;
                println!("Saved the verified local recording.");
            }
            println!("The local fixture reproduced all 14 states under the Windows debugger.");
        }
        _ => return Err("Usage: fixture-replay replay FILE [--at STOP] | compare FIRST SECOND | record NEW_FILE (Windows) | rerun FILE [--save NEW_FILE] (Windows)".into()),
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
