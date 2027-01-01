//! Console-subsystem entry point on every platform, including release Windows.
use ghidra_rust::headless::{self, Analyzer, Error, ErrorCode, Input, Options};
use std::path::PathBuf;

const HELP: &str = "ghidra-rust-headless --binary PATH [--output-project PATH]\n\
  ghidra-rust-headless --project PATH [--binary EXTERNAL_BINARY] [--output-project PATH]\n\n\
Options: --no-debug-info, --use-debug-info, --debug-info PATH, --listing-edits, --allow-debug-type-imports\n\
--inspect writes one format report. --slice INDEX opens a zero-based Mach-O slice.\n\
--raw CPU --entry ADDRESS --region \"KIND NAME OFFSET ADDRESS LENGTH [MEMORY_SIZE]\" (repeat --region)\n\
--debug-info selects a matching local PDB or dSYM file. No automatic PDB lookup.\n\
--listing-edits enables API v2 for listing previews and in-memory edits.\n\
--allow-debug-type-imports enables API v2 for copying reviewed declarations into this session.\n\
--use-debug-info re-enables debug info for a saved project and clears its per-function skips.\n\
Reads API v1 (read-only) and optionally v2 JSON lines from stdin and writes JSON replies to stdout.\n\
Example: {\"api_version\":1,\"id\":1,\"command\":{\"kind\":\"info\"}}\n\
Project source hints are display-only. External projects need --binary.\n\
See docs/headless.md for commands, worker limits, and host containment.\n";

fn main() -> std::process::ExitCode {
    let mut args = std::env::args_os().skip(1).peekable();
    if args.peek().is_some_and(|v| v == "--analysis-worker") {
        args.next();
        return ghidra_rust::worker::run_worker_with(args).map_or_else(
            |e| {
                eprintln!("{e}");
                std::process::ExitCode::FAILURE
            },
            |_| std::process::ExitCode::SUCCESS,
        );
    }
    if args.peek().is_some_and(|v| v == "--help" || v == "-h") {
        print!("{HELP}");
        return std::process::ExitCode::SUCCESS;
    }
    if args.peek().is_some_and(|v| v == "--version") {
        println!(
            "ghidra-rust-headless {} (API {})",
            env!("CARGO_PKG_VERSION"),
            headless::API_VERSION
        );
        return std::process::ExitCode::SUCCESS;
    }
    let result = (|| {
        let mut binary = None;
        let mut cpu = None;
        let mut slice = None;
        let mut inspect = false;
        let mut entry = None;
        let mut map = String::new();
        let mut project = None;
        let mut output = None;
        let mut debug_info = None;
        let mut allow_debug_type_imports = false;
        let mut allow_listing_edits = false;
        let mut use_debug_info = None;
        while let Some(arg) = args.next() {
            if arg == "--inspect" {
                if inspect {
                    return Err(invalid("Duplicate --inspect"));
                }
                inspect = true;
                continue;
            }
            if arg == "--slice" {
                let index = args
                    .next()
                    .and_then(|a| a.into_string().ok())
                    .and_then(|s| s.parse::<usize>().ok())
                    .ok_or_else(|| invalid("--slice requires a zero-based index"))?;
                if slice.replace(index).is_some() {
                    return Err(invalid("Duplicate --slice"));
                }
                continue;
            }
            if arg == "--raw" || arg == "--entry" || arg == "--region" {
                let value = args
                    .next()
                    .and_then(|s| s.into_string().ok())
                    .ok_or_else(|| invalid("Missing UTF-8 loader argument"))?;
                if arg == "--region" {
                    if map.len() + value.len() + 1 > ghidra_rust::loader::MAX_MAP_TEXT {
                        return Err(invalid("Firmware map text exceeds its limit"));
                    }
                    map.push_str(&value);
                    map.push('\n');
                } else if (if arg == "--raw" { &mut cpu } else { &mut entry })
                    .replace(value)
                    .is_some()
                {
                    return Err(invalid("Options may be specified only once"));
                }
                continue;
            }
            if arg == "--listing-edits" {
                if allow_listing_edits {
                    return Err(invalid("Options may be specified only once"));
                }
                allow_listing_edits = true;
                continue;
            }
            if arg == "--allow-debug-type-imports" {
                if allow_debug_type_imports {
                    return Err(invalid("Options may be specified only once"));
                }
                allow_debug_type_imports = true;
                continue;
            }
            if arg == "--no-debug-info" || arg == "--use-debug-info" {
                if use_debug_info.is_some() {
                    return Err(invalid("Options may be specified only once"));
                }
                use_debug_info = Some(arg == "--use-debug-info");
                continue;
            }
            let slot = match arg.to_str() {
                Some("--binary") => &mut binary,
                Some("--project") => &mut project,
                Some("--output-project") => &mut output,
                Some("--debug-info") => &mut debug_info,
                _ => return Err(invalid("Unknown option; use --help")),
            };
            if slot.is_some() {
                return Err(invalid("Options may be specified only once"));
            }
            *slot = Some(PathBuf::from(
                args.next()
                    .ok_or_else(|| invalid("Option requires a path"))?,
            ));
        }
        let mut loader: ghidra_rust::loader::Loader = match (cpu, entry) {
            (None, None) if map.is_empty() => Default::default(),
            (Some(cpu), Some(entry)) => {
                ghidra_rust::loader::Loader::raw(&cpu, &entry, &map).map_err(|e| invalid(&e))?
            }
            _ => {
                return Err(invalid(
                    "Firmware requires --raw CPU --entry ADDRESS and one or more --region values",
                ));
            }
        };
        let input = match (project, binary) {
            (Some(path), external_binary) => Input::Project {
                path,
                external_binary,
            },
            (None, Some(path)) => Input::Binary(path),
            (None, None) => return Err(invalid("Select --binary or --project; use --help")),
        };
        let executable = std::env::current_exe().map_err(|e| invalid(&e.to_string()))?;
        if inspect || slice.is_some() {
            if !loader.automatic()
                || debug_info.is_some()
                || inspect
                    && (slice.is_some()
                        || output.is_some()
                        || use_debug_info.is_some()
                        || allow_debug_type_imports
                        || allow_listing_edits)
            {
                return Err(invalid(
                    "Use --inspect with --binary alone. --slice cannot be combined with firmware or a debug companion.",
                ));
            }
            let Input::Binary(path) = &input else {
                return Err(invalid(
                    "Inspect or select a slice of a binary, not a project",
                ));
            };
            let report = headless::inspect(path, &executable)?;
            if inspect {
                let mut stdout = std::io::stdout().lock();
                serde_json::to_writer(&mut stdout, &report).map_err(|e| invalid(&e.to_string()))?;
                std::io::Write::write_all(&mut stdout, b"\n")
                    .map_err(|e| invalid(&e.to_string()))?;
                return Ok(None);
            }
            if let Some(index) = slice {
                loader = report.slice(index).map_err(|e| invalid(&e))?;
            }
        }
        Analyzer::open(
            input,
            &executable,
            Options {
                loader,
                output_project: output,
                use_debug_info,
                debug_info,
                allow_debug_type_imports,
                allow_listing_edits,
                ..Default::default()
            },
        )
        .map(Some)
    })();
    match result {
        Ok(None) => std::process::ExitCode::SUCCESS,
        Ok(Some(mut analyzer)) => match headless::protocol::serve(
            std::io::stdin().lock(),
            std::io::stdout().lock(),
            &mut analyzer,
        ) {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{error}");
                std::process::ExitCode::FAILURE
            }
        },
        Err(error) => {
            let _ = headless::protocol::write_error(&mut std::io::stdout().lock(), error);
            std::process::ExitCode::FAILURE
        }
    }
}
fn invalid(message: &str) -> Error {
    Error {
        code: ErrorCode::InvalidRequest,
        message: message.into(),
    }
}
