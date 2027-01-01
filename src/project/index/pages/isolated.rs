//! One private pipe pair per traversal. Only a bounded directory or a
//! checksum-verified compressed record crosses the pipe, never a path.
//! The host independently checks returned framing, JSON budgets and semantics.
use super::*;
use crate::windows::WorkerProcess;
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::time::{Duration, Instant};

struct Request {
    tag: u8,
    bytes: Vec<u8>,
    length: usize,
}

impl Request {
    fn header(&self) -> [u8; 9] {
        let mut header = [0; 9];
        header[0] = self.tag;
        header[1..5].copy_from_slice(&(self.bytes.len() as u32).to_le_bytes());
        header[5..].copy_from_slice(&(self.length as u32).to_le_bytes());
        header
    }

    fn seal(&self, reply: &[u8]) -> [u8; 32] {
        Sha256::new()
            .chain_update(self.header())
            .chain_update(&self.bytes)
            .chain_update(reply)
            .finalize()
            .into()
    }

    fn exchange(&self, mut writer: impl Write, mut reader: impl Read) -> Result<Vec<u8>, String> {
        writer.write_all(&self.header()).map_err(io)?;
        writer.write_all(&self.bytes).map_err(io)?;
        writer.flush().map_err(io)?;
        // Only the host controls reply allocation.
        let mut reply = vec![0; self.length];
        reader.read_exact(&mut reply).map_err(io)?;
        let mut seal = [0; 32];
        reader.read_exact(&mut seal).map_err(io)?;
        if seal != self.seal(&reply) {
            return Err("Isolated index response does not match request".into());
        }
        Ok(reply)
    }
}

pub(super) struct Session {
    process: WorkerProcess,
    requests: SyncSender<Request>,
    replies: Receiver<Result<Vec<u8>, String>>,
}

impl Session {
    pub(super) fn start(worker: &Path) -> Result<Self, String> {
        let mut process = crate::windows::isolation::analysis::start_index(worker).map_err(io)?;
        let mut input = process.stdin.take().unwrap();
        let mut output = process.stdout.take().unwrap();
        drop(process.stderr.take());
        let (requests, incoming) = mpsc::sync_channel::<Request>(1);
        let (answers, replies) = mpsc::sync_channel(1);
        let session = Self {
            process,
            requests,
            replies,
        };
        // Keep both directions off the waiting thread. A stalled reader can
        // block a write before the controller has even sent the full record.
        std::thread::Builder::new()
            .name("index-pipes".into())
            .spawn(move || {
                for request in incoming {
                    let reply = request.exchange(&mut input, &mut output);
                    let failed = reply.is_err();
                    if answers.send(reply).is_err() || failed {
                        break;
                    }
                }
            })
            .map_err(io)?;
        Ok(session)
    }

    pub(super) fn request(
        &mut self,
        kind: Option<IndexRecord>,
        bytes: Vec<u8>,
        length: usize,
        token: &CancellationToken,
    ) -> Result<Vec<u8>, String> {
        let tag = match kind {
            None => 0,
            Some(IndexRecord::Function) => 1,
            Some(IndexRecord::References) => 2,
        };
        dimensions(tag, bytes.len(), length)?;
        cancelled(token)?;
        let deadline = Instant::now() + crate::model::WORKER_REQUEST_TIMEOUT;
        self.requests
            .try_send(Request { tag, bytes, length })
            .map_err(|_| "Index worker unavailable")?;
        loop {
            cancelled(token)?;
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err("Index worker timed out".into());
            }
            match self
                .replies
                .recv_timeout(remaining.min(Duration::from_millis(25)))
            {
                Ok(reply) => {
                    cancelled(token)?;
                    return reply;
                }
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(_) => return Err("Index worker disconnected".into()),
            }
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait_for_exit(10_000);
    }
}

fn dimensions(tag: u8, bytes: usize, length: usize) -> Result<(), String> {
    let valid = match tag {
        0 => length == bytes && length <= MAX_TABLE,
        1 | 2 => length <= MAX_FUNCTION_RESULTS && bytes <= MAX_FUNCTION_RESULTS,
        _ => false,
    };
    if !valid || bytes == 0 || length == 0 {
        return Err("Invalid index worker frame".into());
    }
    Ok(())
}

pub(crate) fn read_isolated() -> Result<(), String> {
    crate::windows::isolation::verify_current()?;
    let mut input = std::io::stdin().lock();
    let mut output = std::io::stdout().lock();
    loop {
        let mut header = [0; 9];
        if input.read(&mut header[..1]).map_err(io)? == 0 {
            return Ok(());
        }
        crate::limits::begin_request()?;
        input.read_exact(&mut header[1..]).map_err(io)?;
        let tag = header[0];
        let bytes = u32::from_le_bytes(header[1..5].try_into().unwrap()) as usize;
        let length = u32::from_le_bytes(header[5..].try_into().unwrap()) as usize;
        dimensions(tag, bytes, length)?;
        let mut request = Request {
            tag,
            length,
            bytes: vec![0; bytes],
        };
        input.read_exact(&mut request.bytes).map_err(io)?;
        let decoded;
        let reply = match tag {
            0 => {
                serde_json::from_slice::<Table>(&request.bytes).map_err(|e| e.to_string())?;
                &request.bytes
            }
            _ => {
                decoded = Chunk::inflate(&request.bytes, length)?;
                if tag == 1 {
                    IndexRecord::Function.check(&decoded)?;
                    serde_json::from_slice::<SavedFunction>(&decoded).map_err(|e| e.to_string())?;
                } else {
                    IndexRecord::References.check(&decoded)?;
                    serde_json::from_slice::<CallAnalysis>(&decoded).map_err(|e| e.to_string())?;
                }
                &decoded
            }
        };
        output.write_all(reply).map_err(io)?;
        output.write_all(&request.seal(reply)).map_err(io)?;
        output.flush().map_err(io)?;
    }
}

#[test]
fn isolated_index_rejects_truncated_misbound_or_oversized_records() {
    let mut request = Request {
        tag: 1,
        bytes: vec![42],
        length: 2,
    };
    let mut reply = vec![1, 2];
    reply.extend(request.seal(&reply));
    assert_eq!(request.exchange(Vec::new(), &reply[..]).unwrap(), [1, 2]);
    assert!(request.exchange(Vec::new(), &reply[..33]).is_err());
    request.tag = 2;
    assert!(request.exchange(Vec::new(), &reply[..]).is_err());
    assert!(dimensions(1, MAX_FUNCTION_RESULTS + 1, 1).is_err());
    assert!(dimensions(2, 1, MAX_FUNCTION_RESULTS + 1).is_err());
    assert!(dimensions(0, MAX_TABLE + 1, MAX_TABLE + 1).is_err());
}

#[test]
fn isolated_index_wrong_payload_fails_closed_and_reaps() {
    let mut session = Session::start(&crate::app::test_worker().unwrap()).unwrap();
    let path = session.process.isolation_path();
    assert!(
        session
            .request(
                Some(IndexRecord::Function),
                vec![42],
                1,
                &Default::default()
            )
            .is_err()
    );
    drop(session);
    assert!(!path.try_exists().unwrap());
}
