//! SQLite only sees the selected snapshot in the worker. Return fixed-slot,
//! bounded records to an unnamed spool. No reply selects a path, a SQL
//! statement or an offset. Reuse all host-side semantic and SHA-256 checks.
use super::*;
use std::collections::BTreeMap;
use std::io::{self, Seek, SeekFrom};

const MAGIC: &[u8; 8] = b"GRPROJ01";
const ABSENT: u32 = u32::MAX;

fn error(e: io::Error) -> String {
    format!("Isolated project records: {e}")
}

struct Extracted {
    file: File,
    slots: BTreeMap<&'static str, (u64, usize)>,
}

impl RecordReader for Extracted {
    fn record(&self, key: &str, maximum: usize) -> Result<Option<Record<'_>>, String> {
        let Some(&(offset, length)) = self.slots.get(key) else {
            return Ok(None);
        };
        if length > maximum {
            return Err(format!("Project {key} record exceeds its size limit"));
        }
        // The common loader consumes one record at a time.
        let mut reader = &self.file;
        reader.seek(SeekFrom::Start(offset)).map_err(error)?;
        Ok(Some(Record {
            length,
            reader: Box::new(reader.take(length as u64)),
        }))
    }
}

pub(super) fn load(
    mut snapshot: tempfile::NamedTempFile,
    executable: &Path,
    cancelled: Option<&dyn Fn() -> bool>,
) -> Result<LoadedProject, String> {
    let check = || {
        if cancelled.is_some_and(|stop| stop()) {
            Err("Project open cancelled".to_owned())
        } else {
            Ok(())
        }
    };
    check()?;
    snapshot.flush().map_err(error)?;
    snapshot.rewind().map_err(error)?;
    let (version, records) = crate::windows::isolation::parse(
        executable,
        snapshot.into_file(),
        MAX_PROJECT,
        crate::worker::PROJECT_ARGUMENT,
        cancelled,
        |pipe| receive(io::BufReader::new(pipe)),
    )?;
    ProjectData::load_records(records, version, check)
}

pub(crate) fn read_isolated() -> Result<(), String> {
    let path = crate::windows::isolation::snapshot()?;
    let db = open_snapshot(&path)?;
    let version = verify_database(&db)?;
    let mut out = io::BufWriter::new(io::stdout().lock());
    publish(&db, version, &mut out)?;
    out.flush().map_err(error)
}

fn copy_record(
    mut input: impl Read,
    mut output: impl Write,
    hash: &mut Sha256,
    mut length: usize,
) -> Result<(), String> {
    let mut buffer = [0; 64 * 1024];
    while length > 0 {
        let n = length.min(buffer.len());
        input.read_exact(&mut buffer[..n]).map_err(error)?;
        hash.update(&buffer[..n]);
        output.write_all(&buffer[..n]).map_err(error)?;
        length -= n;
    }
    Ok(())
}

fn publish(db: &Connection, version: i64, mut out: impl Write) -> Result<(), String> {
    out.write_all(MAGIC).map_err(error)?;
    out.write_all(&version.to_le_bytes()).map_err(error)?;
    let mut hash = Sha256::new();
    hash.update(version.to_le_bytes());
    for (key, limit) in RECORD_LIMITS {
        let record = db.record(key, limit)?;
        let size = record
            .as_ref()
            .map_or(ABSENT, |r| r.length as u32)
            .to_le_bytes();
        hash.update(size);
        out.write_all(&size).map_err(error)?;
        if let Some(record) = record {
            copy_record(record.reader, &mut out, &mut hash, record.length)?;
        }
    }
    out.write_all(&hash.finalize()).map_err(error)
}

fn receive(mut input: impl Read) -> Result<(i64, Extracted), String> {
    let mut magic = [0; 8];
    let mut version = [0; 8];
    input.read_exact(&mut magic).map_err(error)?;
    input.read_exact(&mut version).map_err(error)?;
    let version = i64::from_le_bytes(version);
    if &magic != MAGIC || !(1..=VERSION).contains(&version) {
        return Err("Invalid isolated project header".into());
    }
    let mut hash = Sha256::new();
    hash.update(version.to_le_bytes());
    let mut file = tempfile::tempfile().map_err(error)?;
    let mut offset = 0u64;
    let mut slots = BTreeMap::new();
    for (key, limit) in RECORD_LIMITS {
        let mut size = [0; 4];
        input.read_exact(&mut size).map_err(error)?;
        hash.update(size);
        let size = u32::from_le_bytes(size);
        if size == ABSENT {
            continue;
        }
        if size as usize > limit || u64::from(size) > MAX_PROJECT - offset {
            return Err(format!("Oversized isolated project {key}"));
        }
        slots.insert(key, (offset, size as usize));
        copy_record(&mut input, &mut file, &mut hash, size as usize)?;
        offset += u64::from(size);
    }
    let mut digest = [0; 32];
    input.read_exact(&mut digest).map_err(error)?;
    if digest != <[u8; 32]>::from(hash.finalize()) || input.read(&mut [0]).map_err(error)? != 0 {
        return Err("Invalid isolated project checksum or framing".into());
    }
    let keys = slots.keys().map(|key| (*key).to_owned()).collect();
    records::verify_keys(&keys, version, SUPPORTED_EXTENSIONS)?;
    Ok((version, Extracted { file, slots }))
}

#[test]
fn isolated_project_rechecks_lengths_versions_extensions_and_complete_reply() {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch(SCHEMA).unwrap();
    for key in ["body", "annotations", "listing"] {
        db.execute("INSERT INTO project_data VALUES (?1, x'42')", [key])
            .unwrap();
    }
    let encode = |version| {
        let mut bytes = Vec::new();
        publish(&db, version, &mut bytes).unwrap();
        bytes
    };
    let mut bytes = encode(9);
    let (_, records) = receive(&bytes[..]).unwrap();
    assert_eq!(read_blob(&records, "body", 1).unwrap().unwrap(), [0x42]);
    assert!(read_blob(&records, "body", 0).is_err());
    assert!(receive(&encode(6)[..]).is_err());
    for end in [0, 17, bytes.len() - 1] {
        assert!(receive(&bytes[..end]).is_err());
    }
    bytes.push(0);
    assert!(receive(&bytes[..]).is_err());
    bytes.pop();
    bytes[20] ^= 1;
    assert!(receive(&bytes[..]).is_err());
    bytes[16..20].copy_from_slice(&((MAX_BODY + 1) as u32).to_le_bytes());
    assert!(receive(&bytes[..]).is_err());
}
