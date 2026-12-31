//! Opt-in cold worker probe. Always use the production client to install
//! process limits, protect the fixture and validate the reply stream.
use ghidra_rust::client::{WorkerClient, WorkerEvent};
use ghidra_rust::model::{Request, Response, WORKER_REQUEST_TIMEOUT};
use ghidra_rust::performance;
use sha2::{Digest, Sha256};
use std::path::Path;
use std::time::{Duration, Instant};

fn exchange(
    worker: &mut WorkerClient,
    request: Request,
    hash: &mut Sha256,
) -> Result<Response, String> {
    let deadline = Instant::now() + WORKER_REQUEST_TIMEOUT;
    let id = worker.send(request)?;
    while Instant::now() < deadline {
        match worker.poll() {
            Some(WorkerEvent::Reply(reply)) if reply.id == id => {
                serde_json::to_writer(&mut *hash, &reply).map_err(|e| e.to_string())?;
                hash.update(b"\n");
                return Ok(reply.response);
            }
            Some(WorkerEvent::Reply(_)) => return Err("Wrong worker request ID".into()),
            Some(WorkerEvent::Failed(error)) => return Err(error),
            None => std::thread::sleep(Duration::from_millis(1)),
        }
    }
    Err("Worker request timed out".into())
}

fn run(worker: &mut WorkerClient, entry: u64) -> Result<String, String> {
    let mut hash = Sha256::new();
    let open = Request::Open {
        loader: Default::default(),
        path: worker
            .protection()
            .path()
            .to_str()
            .ok_or("Expected a UTF-8 fixture path")?
            .to_owned(),
        debug: Default::default(),
    };
    let Response::Opened { info, .. } = exchange(worker, open, &mut hash)? else {
        return Err("Open failed".into());
    };
    let source = worker.protection().bind_snapshot(&info)?;
    let Response::Graph { view } = exchange(worker, Request::Graph { address: entry }, &mut hash)?
    else {
        return Err("Graph failed".into());
    };
    let Response::Decompiled {
        address,
        text,
        mappings,
        ..
    } = exchange(worker, Request::Decompile { address: entry }, &mut hash)?
    else {
        return Err("Decompile failed".into());
    };
    if view.address != entry
        || view.blocks.is_empty()
        || address != entry
        || text.trim().is_empty()
        || mappings.is_empty()
    {
        return Err("Missing or mismatched function analysis".into());
    }
    source.verify_current_snapshot()?;
    Ok(format!("{:x}", hash.finalize()))
}

fn main() -> Result<(), String> {
    let arguments: Vec<_> = std::env::args_os().skip(1).collect();
    let [executable, binary, entry] = arguments.as_slice() else {
        return Err("Expected trusted worker, fixture and hexadecimal function entry".into());
    };
    let entry = u64::from_str_radix(entry.to_str().ok_or("Invalid entry")?, 16)
        .map_err(|e| e.to_string())?;
    performance::init()?;
    let mut worker = WorkerClient::start_using_executable(
        eframe::egui::Context::default(),
        Path::new(binary),
        Path::new(executable),
    )?;
    let result = run(&mut worker, entry);
    worker.stop_and_wait()?;
    performance::flush()?;
    println!("{}", result?);
    Ok(())
}
