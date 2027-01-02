//! One-shot, out-of-process analyzer API. Independent of the headless API.
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};

pub const VERSION: u16 = 1;
pub const MAX_FRAME: usize = 512 * 1024;
pub const MAX_ROWS: usize = 512;
pub const MAX_TEXT: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    Notes,
    Strings,
    Functions,
}

/// Only the requested records are sent. No paths, binary bytes, or project.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub api_version: u16,
    pub command: String,
    pub scope: Scope,
    pub truncated: bool,
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, MAX_ROWS>")]
    pub records: Vec<Record>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub address: u64,
    pub kind: String,
    pub text: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Response {
    pub api_version: u16,
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, MAX_ROWS>")]
    pub rows: Vec<Finding>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    pub address: u64,
    pub text: String,
}

pub(crate) fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
    if bytes.len() > MAX_FRAME {
        return Err("Analyzer frame exceeds 512 KiB".into());
    }
    crate::bounded::check_json(bytes, 8192, MAX_TEXT)?;
    serde_json::from_slice(bytes).map_err(|e| format!("Invalid analyzer message: {e}"))
}

/// Read one bounded request to EOF and write one response. No ambient desktop connection.
pub fn serve(analyze: impl FnOnce(Request) -> Vec<Finding>) -> Result<(), String> {
    let mut input = Vec::new();
    std::io::stdin()
        .take(MAX_FRAME as u64 + 1)
        .read_to_end(&mut input)
        .map_err(|e| e.to_string())?;
    let request: Request = decode(&input)?;
    if request.api_version != VERSION {
        return Err("Unsupported analyzer API".into());
    }
    let rows = analyze(request);
    if rows.len() > MAX_ROWS || rows.iter().any(|r| r.text.len() > MAX_TEXT) {
        return Err("Analyzer results exceed budget".into());
    }
    let bytes = serde_json::to_vec(&Response {
        api_version: VERSION,
        rows,
    })
    .map_err(|e| e.to_string())?;
    if bytes.len() > MAX_FRAME {
        return Err("Analyzer reply exceeds budget".into());
    }
    std::io::stdout()
        .write_all(&bytes)
        .map_err(|e| e.to_string())
}
