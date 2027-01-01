//! Direct codecs for the largest repeated allocations on the worker pipe.
//! The reader already checked the envelope structure and bounded node
//! counts with check_reply. Decode these bodies as structs so serde need not
//! buffer every function or byte as an internally tagged enum's Content.
use super::{BinaryInfo, MachoLegacySections, Response, SymbolNameSummary, WorkerResponse};
use crate::debug_info::DebugSummary;
use serde::{Deserialize, Serialize};

/// Retain at most a full decimal byte page per pipe between requests.
/// Larger inventories and decompilations release their buffers promptly.
const ENVELOPE: usize = 128;
pub(crate) const REUSE_LIMIT: usize = 4 * super::MAX_BYTE_READ + ENVELOPE;

/// The caller checks the logical length before appending. Bound the
/// capacity too. Ordinary doubling can skip straight past the reusable
/// byte-page size, or allocate another 32 MiB for a final newline.
#[inline]
pub(crate) fn reserve_frame(
    frame: &mut Vec<u8>,
    additional: usize,
    limit: usize,
) -> Result<(), std::collections::TryReserveError> {
    debug_assert!(additional <= limit.saturating_sub(frame.len()));
    if additional <= frame.capacity() - frame.len() {
        return Ok(());
    }
    let needed = frame.len() + additional;
    let ceiling = if needed <= REUSE_LIMIT {
        REUSE_LIMIT.min(limit)
    } else {
        limit
    };
    let doubled = frame.capacity().saturating_mul(2).max(64).max(needed);
    let capacity = if doubled.saturating_add(ENVELOPE) >= ceiling {
        ceiling
    } else {
        doubled
    };
    frame.try_reserve_exact(capacity - frame.len())
}

#[derive(Serialize, Deserialize)]
struct Envelope<T> {
    id: u64,
    response: T,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum OpenTag {
    Opened,
}

#[derive(Serialize, Deserialize)]
struct Opened<I, D, M, S> {
    kind: OpenTag,
    debug: Option<D>,
    info: I,
    #[serde(skip_serializing_if = "Option::is_none")]
    macho_legacy: Option<M>,
    #[serde(skip_serializing_if = "Option::is_none")]
    symbols: Option<S>,
}

pub(crate) fn opened<'a>(
    id: u64,
    info: &'a BinaryInfo,
    debug: Option<&'a DebugSummary>,
    macho_legacy: Option<&'a MachoLegacySections>,
    symbols: Option<&'a SymbolNameSummary>,
) -> impl Serialize + 'a {
    Envelope {
        id,
        response: Opened {
            kind: OpenTag::Opened,
            debug,
            info,
            macho_legacy,
            symbols,
        },
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum BytesTag {
    Bytes,
}

#[derive(Deserialize)]
struct Bytes {
    #[serde(rename = "kind")]
    _kind: BytesTag,
    address: u64,
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, { super::MAX_BYTE_READ }>")]
    bytes: Vec<u8>,
}

pub(crate) fn decode(line: &[u8], kind: &str) -> serde_json::Result<WorkerResponse> {
    match kind {
        "opened" => {
            type Body = Opened<BinaryInfo, DebugSummary, MachoLegacySections, SymbolNameSummary>;
            let Envelope { id, response } = serde_json::from_slice::<Envelope<Body>>(line)?;
            Ok(WorkerResponse {
                id,
                response: Response::Opened {
                    info: response.info,
                    debug: response.debug,
                    macho_legacy: response.macho_legacy,
                    symbols: response.symbols,
                },
            })
        }
        "bytes" => {
            let Envelope { id, response } = serde_json::from_slice::<Envelope<Bytes>>(line)?;
            Ok(WorkerResponse {
                id,
                response: Response::Bytes {
                    address: response.address,
                    bytes: response.bytes,
                },
            })
        }
        _ => serde_json::from_slice(line),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{FunctionInfo, MAX_BYTE_READ};

    #[test]
    fn borrowed_open_is_byte_identical_to_the_owned_protocol() {
        let info = BinaryInfo {
            loader: Default::default(),
            path: "fixture.exe".into(),
            format: "PE".into(),
            architecture: "x86-64".into(),
            entry: 0x1000,
            file_len: 512,
            sha256: "a".repeat(64),
            source_identity: None,
            sections: vec![],
            functions: vec![FunctionInfo {
                address: 0x1000,
                name: "入口\"\\\n".into(),
            }],
            functions_truncated: false,
            warnings: vec![],
        };
        let line = serde_json::to_vec(&opened(7, &info, None, None, None)).unwrap();
        let canonical = WorkerResponse {
            id: 7,
            response: Response::Opened {
                info,
                debug: None,
                macho_legacy: None,
                symbols: None,
            },
        };
        assert_eq!(line, serde_json::to_vec(&canonical).unwrap());
        let shape = crate::bounded::check_reply(&line).unwrap();
        assert_eq!(
            line,
            serde_json::to_vec(&decode(&line, &shape.kind).unwrap()).unwrap()
        );
        assert!(decode(&line, "bytes").is_err());
    }

    #[test]
    fn direct_byte_codec_keeps_the_tag_and_element_limit() {
        let bytes = |count| {
            serde_json::to_vec(&WorkerResponse {
                id: 42,
                response: Response::Bytes {
                    address: u64::MAX,
                    bytes: vec![255; count],
                },
            })
            .unwrap()
        };
        let line = bytes(MAX_BYTE_READ);
        let shape = crate::bounded::check_reply(&line).unwrap();
        assert_eq!(
            line,
            serde_json::to_vec(&decode(&line, &shape.kind).unwrap()).unwrap()
        );
        assert!(decode(&bytes(MAX_BYTE_READ + 1), "bytes").is_err());
        for body in [
            r#"{"kind":"error","bytes":[1],"address":2}"#,
            r#"{"kind":"bytes","bytes":[256],"address":2}"#,
            r#"{"kind":"bytes","bytes":[0],"bytes":[1],"address":2}"#,
        ] {
            assert!(
                decode(
                    format!(r#"{{"id":7,"response":{body}}}"#).as_bytes(),
                    "bytes"
                )
                .is_err()
            );
        }
    }
}
