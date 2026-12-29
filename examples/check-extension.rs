//! Validate and inspect a data-only extension without opening a program.
use ghidra_rust::extensions::{API_VERSION, Package};
use std::{
    env,
    io::{self, Write},
    path::Path,
    process::ExitCode,
};

const USAGE: &str = "Usage: check-extension <package.grext> [--request <command-id> <positive-id>]";

fn inspect() -> Result<String, String> {
    let args: Vec<_> = env::args_os().skip(1).take(5).collect();
    let (path, request) = match args.as_slice() {
        [path] => (path, None),
        [path, flag, name, id] if flag == "--request" => {
            let id: u64 = id.to_str().and_then(|n| n.parse().ok()).ok_or(USAGE)?;
            (path, Some((name.to_str().ok_or(USAGE)?, id)))
        }
        _ => return Err(USAGE.into()),
    };
    let package = Package::load(Path::new(path))?;
    if let Some((name, id)) = request {
        return package
            .commands()
            .find(|command| command.id() == name)
            .ok_or("Unknown command ID")?
            .request_json(id);
    }
    let mut report = format!("{} ({}) · API v{API_VERSION}", package.name(), package.id());
    for command in package.commands() {
        use std::fmt::Write as _;
        write!(
            report,
            "\n{}/{} · {}\n  {}",
            package.id(),
            command.id(),
            command.title(),
            command.parameters()
        )
        .expect("writing to a string");
    }
    Ok(report)
}

fn main() -> ExitCode {
    match inspect().and_then(|s| writeln!(io::stdout().lock(), "{s}").map_err(|e| e.to_string())) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{}", message.escape_debug());
            ExitCode::FAILURE
        }
    }
}
