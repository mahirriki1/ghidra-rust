//! One logical replay, one worker id, one admission check and one reply.
//! Only complete listing/signature replacements may span physical lines.
//! In particular a prefix never mutates the worker, consumes another peer
//! allowance or becomes a command if the sender disappears.
use crate::model::{Request, WorkerRequest};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{BufRead, Read};

pub(crate) const MAX_LINE: usize = 64 * 1024;
const SINGLE: usize = 60 * 1024;
const CHUNK: usize = 42 * 1024; // 56 KiB after base64, plus the small header.
pub(crate) const DOCUMENT: usize = 480 * 1024;
const ENVELOPE: usize = 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    replay_v1: u64,
    bytes: usize,
    digest: [u8; 32],
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Page<'a> {
    id: u64,
    offset: usize,
    data: &'a str,
}

fn supported(request: &Request) -> bool {
    matches!(
        request,
        Request::SyncListing { .. } | Request::SyncSignatures { .. }
    )
}

pub(crate) fn encode(request: &WorkerRequest) -> Result<Vec<u8>, String> {
    let mut bytes = serde_json::to_vec(request).map_err(|e| e.to_string())?;
    if bytes.len() <= SINGLE {
        bytes.push(b'\n');
        return Ok(bytes);
    }
    if !supported(&request.request) || bytes.len() > DOCUMENT + ENVELOPE {
        return Err("Request is too large".into());
    }
    let mut wire = serde_json::to_vec(&Header {
        replay_v1: request.id,
        bytes: bytes.len(),
        digest: Sha256::digest(&bytes).into(),
    })
    .map_err(|e| e.to_string())?;
    wire.push(b'\n');
    for (index, chunk) in bytes.chunks(CHUNK).enumerate() {
        let data = STANDARD.encode(chunk);
        serde_json::to_writer(
            &mut wire,
            &Page {
                id: request.id,
                offset: index * CHUNK,
                data: &data,
            },
        )
        .map_err(|e| e.to_string())?;
        wire.push(b'\n');
    }
    Ok(wire)
}

/// The caller stops the stream on any framing error. Buffer the bounded
/// document privately and verify it before the usual request validation.
pub(crate) fn receive(
    line: &[u8],
    input: &mut impl BufRead,
    last_id: u64,
) -> Result<Option<WorkerRequest>, String> {
    if !line.starts_with(br#"{"replay_v1":"#) {
        return Ok(None);
    }
    let header: Header =
        serde_json::from_slice(line).map_err(|e| format!("Invalid replay header: {e}"))?;
    if header.replay_v1 <= last_id || !(SINGLE + 1..=DOCUMENT + ENVELOPE).contains(&header.bytes) {
        return Err("Invalid replay size or request id".into());
    }
    let mut bytes = Vec::with_capacity(header.bytes);
    let mut frame = Vec::new();
    while bytes.len() < header.bytes {
        frame.clear();
        input
            .by_ref()
            .take(MAX_LINE as u64 + 1)
            .read_until(b'\n', &mut frame)
            .map_err(|e| format!("Replay input failed: {e}"))?;
        if frame.len() > MAX_LINE || frame.last() != Some(&b'\n') {
            return Err("Oversized or incomplete replay page".into());
        }
        let page: Page<'_> =
            serde_json::from_slice(&frame).map_err(|e| format!("Invalid replay page: {e}"))?;
        if page.id != header.replay_v1 || page.offset != bytes.len() {
            return Err("Replay page is out of order or for another request".into());
        }
        let expected = (header.bytes - bytes.len()).min(CHUNK);
        let chunk = STANDARD
            .decode(page.data)
            .map_err(|e| format!("Invalid replay data: {e}"))?;
        if chunk.len() != expected {
            return Err("Replay page length mismatch".into());
        }
        bytes.extend_from_slice(&chunk);
    }
    if <[u8; 32]>::from(Sha256::digest(&bytes)) != header.digest {
        return Err("Replay digest mismatch".into());
    }
    let decoded: WorkerRequest =
        serde_json::from_slice(&bytes).map_err(|e| format!("Invalid replay: {e}"))?;
    if decoded.id != header.replay_v1 || !supported(&decoded.request) {
        return Err("Unexpected replay command or id".into());
    }
    Ok(Some(decoded))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signatures::{FunctionSignature, SignatureBase, SignatureType};

    fn signatures() -> WorkerRequest {
        let signatures: Vec<_> = (0..512)
            .map(|function| FunctionSignature {
                function: 0x1000 + function,
                abi: "x86:LE:64:default".into(),
                engine: crate::signatures::SIGNATURE_FINGERPRINT.into(),
                arguments: Default::default(),
                convention: Default::default(),
                parameters: Vec::new(),
                type_context: String::new(),
                return_type: SignatureType {
                    base: SignatureBase::Void,
                    pointer_depth: 0,
                },
            })
            .collect();
        crate::signatures::validate_signatures(&signatures).unwrap();
        WorkerRequest {
            id: 17,
            request: Request::SyncSignatures {
                binary_sha256: "a".repeat(64),
                context: crate::signatures::state_digest(&signatures),
                signatures,
            },
        }
    }

    #[test]
    fn replay_lines_form_one_commit_and_preserve_next_request() {
        let request = signatures();
        let wire = encode(&request).unwrap();
        let mut lines = wire.split_inclusive(|&b| b == b'\n').collect::<Vec<_>>();
        assert!(lines.len() >= 4 && lines.iter().all(|l| l.len() <= MAX_LINE));
        let following = b"{\"id\":18}\n";
        let rest = [&wire[lines[0].len()..], following].concat();
        let mut input = rest.as_slice();
        let received = receive(lines[0], &mut input, 16).unwrap().unwrap();
        assert_eq!(input, following);
        assert_eq!(
            serde_json::to_vec(&received).unwrap(),
            serde_json::to_vec(&request).unwrap()
        );
        assert!(receive(lines[0], &mut rest.as_slice(), 17).is_err());
        assert!(receive(lines[0], &mut lines[1], 0).is_err());
        assert!(receive(lines[0], &mut lines[2], 0).is_err());
        let mut damaged = rest;
        let offset = damaged
            .windows(8)
            .position(|s| s == b"\"data\":\"")
            .unwrap()
            + 8;
        damaged[offset] = b'A';
        assert!(
            receive(lines[0], &mut damaged.as_slice(), 0)
                .unwrap_err()
                .contains("digest")
        );
    }

    #[test]
    fn ordinary_requests_still_have_one_line_and_their_original_limit() {
        let request = |n| WorkerRequest {
            id: 1,
            request: Request::Rename {
                address: 42,
                name: "x".repeat(n),
            },
        };
        let normal = encode(&request(5)).unwrap();
        assert!(serde_json::from_slice::<WorkerRequest>(&normal).is_ok());
        assert!(encode(&request(SINGLE)).is_err());
    }
}
